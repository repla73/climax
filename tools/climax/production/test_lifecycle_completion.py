"""Focused lifecycle capacity checks; synthetic profiles are not qualification.

Native replay/allocator execution is modeled only at explicit process edges.
These tests exercise the real producer, immutable handoff, admission arithmetic
and interrupted publisher logic. They never create an installed runtime.
"""
from contextlib import closing, contextmanager
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

import completion_storage as c
import install as i


def synthetic_evidence(source_sha,images):
    """Pure arithmetic fixture; the production evidence importer rejects it."""
    stores={}
    for name,maximum in (('broker',64*1024**2),('supervisor',128*1024**2)):
        physical=c.physical_bounds(name,maximum,'climax.broker-store/2')
        stores[name]={'limits':{'events':128,'attempts':16,'exchanges':16},
            'database':{'max_bytes':maximum,'write_bytes':0 if name=='broker' else 4096,
                        'allocation_model':'broker-checkpoint-preallocated/1' if name=='broker' else None},
            'image_limit_bytes':16*1024**2 if name=='broker' else None,
            'write_bytes':physical['write_bytes'],'write_inodes':physical['write_inodes']}
    def part(name,factor=1):
        spec=stores[name]
        return {'store':name,'bytes':factor*spec['write_bytes'],'inodes':factor*spec['write_inodes'],
                'slots':{'events':factor,'attempts':0,'exchanges':0},
                'database_growth_bytes':factor*spec['database']['write_bytes']}
    profiles=[{'name':'ordinary','route':'ordinary','image_growth_bytes':65536,
        'parts':[part(name,2) for name in stores],
        'completion_minimum':{'image_growth_bytes':0,'parts':[part(name) for name in stores]}}]
    profiles += [{'name':'maintenance-'+name,'route':'maintenance','image_growth_bytes':0,'parts':[part(name)]}
                 for name in stores]
    derivations=[]
    for profile in profiles:
        proof={'schema':'climax.completion-bound-derivation/1','source_sha256':source_sha,'native_images':images,
            'route':profile['route'],'complete':True,'basis':'calculated_source_bound',
            'calculation':{'test_fixture_only':profile['name']}}
        profile['derivation_sha256']=c.sha(proof);derivations.append(proof)
    routes=['maintenance','ordinary','recovery']
    return {'schema':'climax.completion-qualification-evidence/1','source_sha256':source_sha,
        'platform':'linux-x86_64-glibc','native_images':images,'broker_format':'climax.broker-store/2',
        'stores':stores,'profiles':profiles,'max_owners':4,'derivations':derivations,
        'native_checks':[{'route':route,'result':'pass','artifact_sha256':c.sha(['test_fixture',route])} for route in routes],
        'coverage':{'scope':'complete-unchanged-reservation-contract/1','routes':routes,
            'native_owner_identity':True,'database_headroom':True,'completion_minimum':True,'original_recovery':True}}


def profile_fixture(*,administrative=False):
    images={'bin/climax-workload-launcher':'a'*64,'bin/climax-broker-service':'b'*64,
            'bin/climax-supervisor-service':'c'*64}
    evidence=synthetic_evidence('d'*64,images)
    full={'schema':c.RELEASE_PROFILE,'source_sha256':'d'*64,'native_images':images,
        'evidence':[{'path':'provenance/completion-evidence.json','sha256':c.sha(evidence)}],
        **{key:deepcopy(evidence[key]) for key in ('broker_format','stores','profiles','max_owners')}}
    if administrative:
        full['stores']['admin']=deepcopy(full['stores']['supervisor'])
        full['native_images']['bin/climax-admin-launcher']='7'*64
        for source,name,route in [(next(p for p in full['profiles'] if p['route']=='ordinary'),'admin','admin'),
                                  (next(p for p in full['profiles'] if p['name']=='maintenance-supervisor'),'maintenance-admin','maintenance')]:
            profile=deepcopy(source);profile.update(name=name,route=route)
            for part in profile['parts']+profile.get('completion_minimum',{}).get('parts',[]):
                if part['store']=='supervisor':part['store']='admin'
            full['profiles'].append(profile)
    return c.validate_release_profile(full)


def runtime_fixture():
    owner={'ref':'native-original','generation':1,'store_uuid':'retained-store','store_generation':1}
    return {'schema':'climax.completion-runtime/1','book':{'path':'/etc/climax/original.book.json','sha256':'b'*64},
        'host':{'host_ref':'host-original','host_generation':1},'broker':owner,
        'launcher_sha256':'c'*64,'activation':{'path':'/var/lib/climax/host/lifecycle/activation.json','sha256':'1'*64,'uid':1001},
        'release':{'manifest_path':'/opt/climax/releases/old/manifest.json','sha256':'d'*64},
        'host_runtime':[{'path':'/usr/lib/libc.so','sha256':'e'*64}],
        'stores':{'broker':{'owner':owner,'peer':{'asset':'bin/climax-broker-service','uid':1001,'gid':1002,'image_sha256':'f'*64},
                            'limits':{'events':100,'attempts':10,'exchanges':10},'maintenance':{'original':{'operation_id':'retained'}}},
                  'supervisor':{'owner':dict(owner,ref='supervisor'),'peer':{'asset':'bin/climax-supervisor-service','uid':1001,'gid':1002,'image_sha256':'a'*64},
                                'limits':{'events':100,'attempts':10,'exchanges':10},'maintenance':{'original':{'operation_id':'retained-supervisor'}}}},
        'profiles':{'ordinary':'original-profile','admin':None}}


def native_bounds_fixture(original):
    """Explicit modeled native metadata; never a qualification receipt."""
    broker={'original':deepcopy(original),'commands':16,'stdout_limit_bytes':65536,'stderr_limit_bytes':65536,
        'terminal':True,'completion':False,'retirement':None,'prestart_collected':False,'attempts':[{
            'attempt_id':'retained-attempt','permit_consumed':True,'receipt_present':True,'terminal':True,
            'quiescent':True,'output_proven':True,'collection':None}]}
    controls={'prepare':1,'start':1,'status':0,'cancel':0,'collect':0,'destroy':0}
    supervisor={'original':deepcopy(original),'attempt_id':'retained-attempt','commands':16,
        'commands_started':1,'commands_completed':1,'retained_batches':2,'uncollected_batches':2,
        'eof_collected':False,'stdout_retained_bytes':4096,'stderr_retained_bytes':4096,
        'stdout_limit_bytes':65536,'stderr_limit_bytes':65536,'state':'exited','finished':True,
        'permit_issued':True,'permit_consumed':True,'recovery_unknown':False,'cancel_requested':False,
        'truncated':False,'receipt_present':True,'output_proven':True,'cleanup_proven':True,'residue_none':True,
        'control_exchanges':controls,'successful_controls':deepcopy(controls)}
    return broker,supervisor


class ProfileTests(unittest.TestCase):
    def test_physical_source_ceiling_is_separate_from_measured_completion(self):
        for name,maximum in [('broker',64*1024**2),('supervisor',128*1024**2),('admin',256*1024**2)]:
            value=c.physical_bounds(name,maximum,'climax.broker-store/2')
            database=value['database'];wal=value['files'][database+'-wal']
            self.assertGreaterEqual(wal,32+(maximum//4096)*(4096+24))
            self.assertEqual(wal%4096,0)
            self.assertGreaterEqual(value['write_bytes'],2*(maximum+wal+1024**2))
            self.assertEqual(value['source_total_bytes'],sum(value['files'].values()))
            self.assertNotIn('measurement_sha256',value)
        with self.assertRaisesRegex(ValueError,'completion_profile_bound'):
            c.physical_bounds('supervisor',128*1024**2+4096,'climax.broker-store/2')

    def test_profile_requires_complete_grant_and_original_envelope(self):
        profile=profile_fixture();c.validate_release_profile(profile)
        for field in ('bytes','inodes','database_growth_bytes'):
            changed=deepcopy(profile);ordinary=next(p for p in changed['profiles'] if p['route']=='ordinary')
            part=next(p for p in ordinary['parts'] if p['store']=='supervisor')
            minimum=next(p for p in ordinary['completion_minimum']['parts'] if p['store']=='supervisor')
            part[field]=minimum[field]
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'completion_profile_grant_minimum'):
                c.validate_release_profile(changed)

    def test_source_bounds_cannot_be_replaced_by_smaller_sample(self):
        value=profile_fixture();value['stores']['supervisor']['write_bytes']=4096
        with self.assertRaisesRegex(ValueError,'completion_profile_bound'):
            c.validate_release_profile(value)

    def test_builder_refuses_changed_source_image_target_and_missing_checks(self):
        images={'bin/climax-workload-launcher':'a'*64,'bin/climax-broker-service':'b'*64,'bin/climax-supervisor-service':'c'*64}
        original=synthetic_evidence('d'*64,images)
        for field,replacement in [('source_sha256','0'*64),('platform','other'),('native_images',{})]:
            changed=deepcopy(original);changed[field]=replacement
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'completion_evidence_subject_changed'):
                c.release_profile_from_evidence('d'*64,images,{'path':'provenance/evidence.json','sha256':c.sha(changed)},
                                                changed,platform=original['platform'])
        changed=deepcopy(original);changed['native_checks']=[]
        with self.assertRaisesRegex(ValueError,'completion_evidence_native_checks'):
            c.release_profile_from_evidence('d'*64,images,{'path':'provenance/evidence.json','sha256':c.sha(changed)},changed,
                                            platform=original['platform'])

    def test_calculated_recipe_cannot_qualify_from_pass_rows_alone(self):
        images=profile_fixture()['native_images']
        evidence=synthetic_evidence('d'*64,images)
        with self.assertRaisesRegex(ValueError,'completion_evidence_native_artifacts_required'):
            c.release_profile_from_evidence('d'*64,images,{'path':'provenance/evidence.json','sha256':c.sha(evidence)},
                evidence,platform='linux-x86_64-glibc')
        derivation=evidence['derivations'][0];old=c.sha(derivation)
        derivation['calculation']={'schema':'climax.completion-source-calculation/1'}
        for row in evidence['profiles']:
            if row['derivation_sha256']==old:row['derivation_sha256']=c.sha(derivation)
        with self.assertRaisesRegex(ValueError,'completion_evidence_native_artifacts_required'):
            c.release_profile_from_evidence('d'*64,images,{'path':'provenance/evidence.json','sha256':c.sha(evidence)},
                evidence,platform='linux-x86_64-glibc')

    def test_native_artifacts_resolve_only_inventory_copies_and_exact_bytes(self):
        payload=c.canonical({'retained':'native artifact'})
        evidence={'native_artifacts':[{'path':'provenance/completion-native/'+name+'.json',
            'sha256':i.digest(payload),'original_path':'/absent/maintainer/'+name+'.json'} for name in ('ordinary','storage')],
            'native_receipts':{name:'/absent/maintainer/'+name+'.json' for name in ('ordinary','storage')}}
        asset=Mock(return_value=payload);reader=c.evidence_artifact_reader(evidence,asset)
        self.assertEqual(reader(Path('/absent/maintainer/storage.json')),({'retained':'native artifact'},payload))
        asset.assert_called_once_with('provenance/completion-native/storage.json',4*c.LIMIT)
        with self.assertRaisesRegex(ValueError,'completion_evidence_artifact_missing'):
            reader(Path('/absent/maintainer/unlisted.json'))
        asset.return_value=payload+b'\n'
        with self.assertRaisesRegex(ValueError,'completion_evidence_artifact_changed'):
            reader(Path('/absent/maintainer/storage.json'))
        for field,value in [('path','provenance/completion-native/../unrelated'),
                            ('original_path','/absent/maintainer/ordinary.json')]:
            changed=deepcopy(evidence);changed['native_artifacts'][1][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'completion_evidence_artifact_path'):
                c.evidence_artifact_reader(changed,asset)

    def test_completed_history_uses_one_transient_allocation_then_unfinished_credit(self):
        import completion_profile_source as source
        images=profile_fixture()['native_images']
        calculated=source.calculate({'files':[{'path':name,'sha256':digest} for name,digest in source.SOURCE_PINS.items()]},
            'd'*64,images,'linux-x86_64-glibc','climax.broker-store/2')
        profile=c.validate_release_profile({'schema':c.RELEASE_PROFILE,'source_sha256':'d'*64,'native_images':images,
            'broker_format':'climax.broker-store/2','evidence':[{'path':'provenance/test-only.json','sha256':'f'*64}],
            **{key:calculated[key] for key in ('stores','profiles','max_owners')}})
        originals=[{'operation_id':'retained-'+str(index),'route':'ordinary'} for index in range(3)]
        observed={'usage':{name:{'used':{'events':0,'attempts':0,'exchanges':0}} for name in profile['stores']},
            'originals':originals,'retirements':[{'original':deepcopy(original),'terminal':True,
                'stdout_eof':True,'stderr_eof':True,'cleanup_complete':True,'floor_published':True,'uncertain':False,
                'receipts_sha256':c.sha(['modeled-native-proof',original])} for original in originals[:2]]}
        observed['usage']['broker']['head_bytes']=1024
        measurement={'stores':{'broker':{'database_bytes':48*1024**2},'supervisor':{'database_bytes':4096}}}
        before=deepcopy(observed);c._profile_headroom(profile,measurement,observed);self.assertEqual(before,observed)
        # A completion label alone does not reduce funding. Two unfinished
        # full tails cannot fit this genuine finite supervisor ceiling.
        changed=deepcopy(observed);changed['retirements'].pop()
        with self.assertRaisesRegex(ValueError,'completion_native_database_headroom'):
            c._profile_headroom(profile,measurement,changed)
        changed=deepcopy(observed);changed['retirements'][0]['original']['operation_id']='foreign'
        with self.assertRaisesRegex(ValueError,'completion_native_retirement_required'):
            c._profile_headroom(profile,measurement,changed)
        changed=deepcopy(measurement);changed['stores']['supervisor']['database_bytes']=128*1024**2
        with self.assertRaisesRegex(ValueError,'completion_native_database_headroom'):
            c._profile_headroom(profile,changed,observed)

    def test_retained_originals_use_database_logical_and_image_headroom(self):
        profile=profile_fixture()
        observed={'usage':{name:{'used':{'events':0,'attempts':0,'exchanges':0}} for name in profile['stores']},
                  'originals':[{'route':'ordinary','operation_id':'unchanged-original'}]}
        observed['usage']['broker']['head_bytes']=1024
        measurement={'stores':{name:{'database_bytes':48*1024**2 if name=='broker' else 4096} for name in profile['stores']}}
        original=deepcopy(observed);c._profile_headroom(profile,measurement,observed);self.assertEqual(observed,original)
        changed=deepcopy(observed);changed['usage']['supervisor']['used']['events']=profile['stores']['supervisor']['limits']['events']
        with self.assertRaisesRegex(ValueError,'completion_native_logical_headroom'):c._profile_headroom(profile,measurement,changed)
        changed=deepcopy(measurement);changed['stores']['supervisor']['database_bytes']=128*1024**2
        with self.assertRaisesRegex(ValueError,'completion_native_database_headroom'):c._profile_headroom(profile,changed,observed)
        changed=deepcopy(observed);changed['usage']['broker']['head_bytes']=16*1024**2
        with self.assertRaisesRegex(ValueError,'completion_native_image_headroom'):c._profile_headroom(profile,measurement,changed)
        changed=deepcopy(observed);changed['originals'][0]['route']='new-unsupported-route'
        with self.assertRaisesRegex(ValueError,'completion_original_route_unqualified'):c._profile_headroom(profile,measurement,changed)

    def test_candidate_provenance_may_change_but_reservation_contract_cannot(self):
        old=profile_fixture();candidate=deepcopy(old)
        candidate['source_sha256']='1'*64;candidate['native_images']['bin/climax-supervisor-service']='2'*64
        for index,row in enumerate(candidate['profiles']):row['derivation_sha256']=c.sha(['new-source-bound-derivation',index])
        book={'max_owners':old['max_owners'],'profiles':deepcopy(old['profiles']),'stores':[]}
        runtime={'stores':{}}
        for name,spec in old['stores'].items():
            book['stores'].append({'name':name,'limits':spec['limits'],'image_limit_bytes':spec['image_limit_bytes'],
                                   'database':spec['database']})
            maintenance=next(p['name'] for p in old['profiles'] if p['route']=='maintenance' and p['parts'][0]['store']==name)
            runtime['stores'][name]=dict(spec,maintenance={'profile':maintenance})
        retained=deepcopy(book)
        self.assertTrue(c.profile_covers_book(candidate,book,runtime));self.assertEqual(book,retained)
        for key in ('bytes','slots','database_growth_bytes'):
            changed=deepcopy(candidate);part=changed['profiles'][0]['parts'][1]
            if key=='slots':part['slots']['events']+=1
            else:part[key]+=4096
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'completion_candidate_contract_unqualified'):
                c.profile_covers_book(changed,book,runtime)

    def test_optional_bundled_admin_profile_does_not_enroll_admin_store(self):
        full=profile_fixture(administrative=True);original=profile_fixture()
        untouched=deepcopy(full);c.validate_release_profile(full)
        selected=c.select_profile(full,{'broker','supervisor'})
        self.assertEqual(selected,original);self.assertEqual(full,untouched)
        self.assertEqual(set(selected['stores']),{'broker','supervisor'})
        self.assertNotIn('bin/climax-admin-launcher',selected['native_images'])
        self.assertTrue(all(p['route']!='admin' for p in selected['profiles']))
        self.assertEqual(c.select_profile(full,{'broker','supervisor','admin'}),full)
        with self.assertRaisesRegex(ValueError,'completion_profile_roles'):
            c.select_profile(original,{'broker','supervisor','admin'})


class RetainedEnvelopeTests(unittest.TestCase):
    def setUp(self):
        import completion_profile_source as source
        from platform_contract import target
        self.profile=profile_fixture()
        next(row for row in self.profile['profiles'] if row['route']=='ordinary')['name']='source-separated-ordinary-v1'
        platform='linux-x86_64-glibc';selected=target(platform)['separated_profile']
        self.manifest={'platform':platform,'profile':source.EXECUTION_PROFILE,
            'files':[{'path':'provenance/'+selected['file'],'sha256':selected['sha256']}]}
        self.enrollment={'identity':{'profile':{'ref':source.EXECUTION_PROFILE,'policy_digest':selected['sha256']}},
            'workload':{'schema':'climax.workload-context/2','profile_sha256':selected['sha256']}}
        original={'host':{'host_ref':'retained','host_generation':1},'broker':{'ref':'broker'},
                  'operation_id':'unchanged-operation','request_digest':'1'*64,'retry_digest':'2'*64,
                  'route':'ordinary','generation':1,'native_owner':{'ref':'supervisor'}}
        self.broker,self.supervisor=native_bounds_fixture(original)
        self.reports={'broker':{'completion_observation':{'originals':[deepcopy(original)]},
            'completion_bounds':{'schema':'climax.broker-completion-bounds/1','originals':[self.broker]}},
            'supervisor':{'completion_observation':{'originals':[deepcopy(original)],'used':{'attempts':1,'exchanges':2}},
                'completion_bounds':{'schema':'climax.supervisor-completion-bounds/1','attempts':[self.supervisor]}}}

    def check(self):
        c.source_retained_bounds(self.profile,self.manifest,self.enrollment,self.reports)

    def test_stopped_native_tail_preserves_all_originals_and_history(self):
        before=deepcopy(self.reports);self.check();self.assertEqual(before,self.reports)
        # Actual copied profile identity is required, even when manifest text
        # and raw enrollment separately happen to name the same profile.
        self.enrollment['workload']['profile_sha256']='f'*64
        with self.assertRaisesRegex(ValueError,'completion_retained_profile_unsupported'):self.check()

    def test_missing_or_omitted_native_metadata_never_means_no_history(self):
        original=deepcopy(self.reports)
        self.reports['supervisor'].pop('completion_bounds')
        with self.assertRaisesRegex(ValueError,'completion_retained_bounds_required'):self.check()
        self.reports=deepcopy(original);self.reports['supervisor']['completion_bounds']['attempts']=[]
        with self.assertRaisesRegex(ValueError,'completion_retained_bounds_changed'):self.check()
        self.reports=deepcopy(original);self.reports['broker']['completion_bounds']['originals'][0]['original']['operation_id']='reset'
        with self.assertRaisesRegex(ValueError,'completion_retained_bounds_changed'):self.check()

    def test_native_retrieval_does_not_substitute_for_broker_collection(self):
        self.supervisor.update(retained_batches=200,uncollected_batches=0,eof_collected=True)
        with self.assertRaisesRegex(ValueError,'completion_retained_tail_unqualified'):self.check()
        self.broker['attempts'][0]['collection']={'evidence_kind':'receipt','cursor':140,'eof':False,
                                                'stdout_bytes':100,'stderr_bytes':100}
        self.check()  # all 200 historical batches remain; only 60 are pending.
        self.broker['attempts'][0]['collection']['cursor']=201
        with self.assertRaisesRegex(ValueError,'completion_retained_bounds_changed'):self.check()

    def test_old_large_finished_history_is_retained_but_new_execution_needs_evidence(self):
        self.broker['commands']=self.supervisor['commands']=64
        self.check()  # native terminal/cleanup proof leaves no future effects.
        self.broker['completion']=True
        self.broker['attempts'][0]['collection']={'evidence_kind':'receipt','cursor':2,'eof':True,
                                                'stdout_bytes':4096,'stderr_bytes':4096}
        before=deepcopy(self.reports);self.check();self.assertEqual(before,self.reports)
        self.broker['completion']=False
        self.broker['attempts'][0]['collection']=None
        self.supervisor.update(state='prepared',finished=False,commands_started=0,commands_completed=0,
            permit_issued=False,permit_consumed=False,receipt_present=False,output_proven=False,
            cleanup_proven=False,residue_none=False,stdout_retained_bytes=0,stderr_retained_bytes=0,
            retained_batches=0,uncollected_batches=0)
        self.broker['attempts'][0].update(permit_consumed=False,receipt_present=False,terminal=False,
                                         quiescent=False,output_proven=False)
        with self.assertRaisesRegex(ValueError,'completion_retained_tail_unqualified'):self.check()

    def test_consumed_partial_output_cut_cannot_reissue_native_effects(self):
        # A valid one-byte final partial may be journaled before command_exit.
        # Supervisor::new reconciles this consumed stopped owner once; it does
        # not allocate a new native invocation or predict further output.
        self.supervisor.update(state='running',finished=False,commands_completed=0,retained_batches=1,
            uncollected_batches=1,stdout_retained_bytes=1,stderr_retained_bytes=0,
            output_proven=False,cleanup_proven=False,residue_none=False)
        self.broker['attempts'][0].update(terminal=False,quiescent=False,output_proven=False)
        before=deepcopy(self.reports);self.check();self.assertEqual(before,self.reports)

    def test_multiple_unclosed_attempts_cannot_share_one_tail(self):
        second=deepcopy(self.broker['attempts'][0]);second['attempt_id']='later-attempt'
        self.broker['attempts'].append(second)
        native=deepcopy(self.supervisor);native['attempt_id']='later-attempt'
        self.reports['supervisor']['completion_bounds']['attempts'].append(native)
        observed=self.reports['supervisor']['completion_observation']
        observed['originals'].append(deepcopy(native['original']));observed['used'].update(attempts=2,exchanges=4)
        with self.assertRaisesRegex(ValueError,'completion_retained_tail_unqualified'):self.check()
        self.broker['attempts'][0]['collection']={'evidence_kind':'receipt','cursor':2,'eof':True,
                                                'stdout_bytes':4096,'stderr_bytes':4096}
        self.check()
        self.assertEqual(len(self.reports['supervisor']['completion_bounds']['attempts']),2)

    def test_admitted_operation_without_native_attempt_still_binds_old_plan_limits(self):
        self.broker['commands']=64;self.broker['attempts']=[]
        self.reports['supervisor']['completion_bounds']['attempts']=[]
        self.reports['supervisor']['completion_observation']={'originals':[],'used':{'attempts':0,'exchanges':0}}
        with self.assertRaisesRegex(ValueError,'completion_retained_tail_unqualified'):self.check()
        self.broker['commands']=16;self.check()


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.runtime=runtime_fixture();self.saved={'before_hex':c.canonical(self.runtime).hex(),'identity':{'retained':True}}
        self.qualification={'source_sha256':'a'*64,'release_sha256':'2'*64,'measurement_sha256':'b'*64}
        successor=deepcopy(self.runtime);successor['release']={'manifest_path':'/opt/climax/releases/new/manifest.json','sha256':'2'*64}
        successor['launcher_sha256']='3'*64;successor['stores']['broker']['peer']['image_sha256']='4'*64
        self.saved.update(successor=successor,qualification=self.qualification,
                          original_qualification=dict(self.qualification,release_sha256='d'*64))

    def test_requalification_binds_actual_future_activation_and_preserves_reservations(self):
        old=deepcopy(self.saved)
        before,after,certificate=c._handoff_documents(self.saved,'5'*64)
        selected=json.loads(after);proof=json.loads(certificate[1]);projection=dict(selected);projection.pop('requalification')
        self.assertEqual(before,c.canonical(self.runtime))
        self.assertEqual(proof['runtime_sha256'],c.sha(projection))
        self.assertEqual(selected['activation']['sha256'],'5'*64)
        self.assertEqual(selected['requalification'],{'path':str(certificate[0]),'sha256':c.sha(proof)})
        self.assertEqual(c._runtime_contract(selected),c._runtime_contract(self.runtime))
        self.assertEqual(proof['original_qualification'],self.saved['original_qualification'])
        self.assertEqual(self.saved,old)
        changed=c._handoff_documents(self.saved,'6'*64)
        self.assertNotEqual(certificate[0],changed[2][0])
        self.assertNotEqual(proof['runtime_sha256'],json.loads(changed[2][1])['runtime_sha256'])

    def test_changed_owner_or_reservation_cannot_hide_in_requalification(self):
        for field in ('owner','limits','maintenance'):
            changed=deepcopy(self.saved);changed['successor']['stores']['broker'][field]={'changed':True}
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'completion_reservation_contract_changed'):
                c._handoff_documents(changed,'5'*64)
        changed=deepcopy(self.saved);changed['qualification']['release_sha256']='9'*64
        with self.assertRaisesRegex(ValueError,'completion_source_qualification'):c._handoff_documents(changed,'5'*64)

    def test_missing_first_selector_requires_original_provision(self):
        changed=deepcopy(self.saved);changed.update(before_hex=None,identity=None)
        with self.assertRaisesRegex(ValueError,'completion_setup_original_required'):c._handoff_documents(changed,'5'*64)
        changed['provision']={'plan':{'path':'original'},'ready':{'path':'original-ready'}}
        self.assertIsNone(c._handoff_documents(changed,'5'*64)[0])

    def test_existing_requalification_cannot_be_carried_to_new_activation(self):
        before,after,_=c._handoff_documents(self.saved,'5'*64)
        stale={'before_hex':after.hex(),'identity':{}}
        with self.assertRaisesRegex(ValueError,'completion_runtime_requalification_required'):c._handoff_documents(stale,'6'*64)

    def test_handoff_funds_certificate_and_larger_runtime(self):
        bound={'record_count':1,'payload_bytes':0,'successor_inodes':0,'max_record_bytes':0,'writes':[],
               'new_directories':0,'directories':[]}
        saved={'completion_runtime':self.saved,'request':{'expected_activation':'1'*64},'transaction':'update-original'}
        result=c.setup_handoff_bound(bound,saved)
        _,after,proof=c._handoff_documents(self.saved,'1'*64)
        self.assertEqual(result['record_count'],3)
        self.assertEqual(result['payload_bytes'],len(after)+len(proof[1]))
        self.assertEqual({row['label'] for row in result['writes']},{'completion-runtime','completion-requalification'})
        self.assertEqual(bound['payload_bytes'],0)

    def test_interruption_after_certificate_resumes_same_runtime_and_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime=Path(tmp)/'runtime.json';files={};publications=[]
            original=deepcopy(self.saved);original.update(before_hex=None,identity=None,provision={'plan':{},'ready':{}})
            saved={'completion_runtime':original,'transaction':'update-original'}
            system=SimpleNamespace(path=lambda path:Path(path),installer_lease_check=Mock())
            def create(path,raw,mode,system,**kwargs):
                if str(path) in files:self.assertEqual(files[str(path)],raw)
                else:files[str(path)]=raw;publications.append(str(path))
            def read(path,*args,**kwargs):return files[str(path)]
            with patch.object(c,'RUNTIME',runtime),patch.object(c,'present',side_effect=lambda path:str(path) in files), \
                 patch.object(i,'atomic_new_file',side_effect=create),patch.object(i,'file_bytes',side_effect=read), \
                 patch.object(i,'sync_verified_file'):
                exchange=Mock();stopped=Mock();publish=c.setup_runtime_handoff(system,saved,exchange,stopped)
                with self.assertRaisesRegex(ValueError,'completion_setup_runtime_unpublished'):publish('verify','5'*64)
                self.assertEqual(files,{})
                create_count=0
                def crash(path,raw,mode,system,**kwargs):
                    nonlocal create_count
                    create_count+=1
                    if create_count==2:raise OSError('interrupted-runtime-publication')
                    create(path,raw,mode,system,**kwargs)
                with patch.object(i,'atomic_new_file',side_effect=crash),self.assertRaisesRegex(OSError,'interrupted'):
                    publish('publish','5'*64)
                self.assertNotIn(str(runtime),files);self.assertEqual(len(files),1)
                certificate=dict(files);publish('publish','5'*64);publish('verify','5'*64)
                publish('publish','5'*64);publish('verify','5'*64)
                self.assertEqual(len(files),2);self.assertTrue(all(files[key]==value for key,value in certificate.items()))
                self.assertEqual(len(publications),2)
                selected=json.loads(files[str(runtime)])
                self.assertEqual(selected['activation']['sha256'],'5'*64)
                self.assertEqual(c._runtime_contract(selected),c._runtime_contract(self.runtime))


class LifecycleBoundaryTests(unittest.TestCase):
    def test_packaged_enrollment_context_preserves_envelope_and_execution_overlay(self):
        # Execute the actual child program against the existing upgrade context
        # reader. Only the uid-changing subprocess boundary is modeled here.
        import host
        original={'schema':'climax.host-enrollment/1','hostname':'retained-host',
                  'components':{'broker':{'ref':'broker-original'},'supervisor':{'ref':'supervisor-original'}},
                  'identity':{'run_as':{'ref':'same-user'},'profile':{'policy_digest':'a'*64}},
                  'workspace':'/retained/workspace','execution_store':None,'executables':[]}
        envelope=host.upgrade_api().native_envelope(c.canonical(original))
        for overlay in (None,{'executables':[],'execution_store':{'directory':'/retained/receipts'}}):
            value=deepcopy(envelope)
            if overlay is not None:value['execution']=overlay
            with self.subTest(overlay=overlay),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/'enrollment.json';raw=c.canonical(value);path.write_bytes(raw);path.chmod(0o600)
                expected=host.upgrade_api().context(host.upgrade_api().effective_enrollment(value),path)
                def invoke(command,**kwargs):
                    output=io.BytesIO()
                    with patch.object(sys,'argv',[command[0],*command[5:]]), \
                         patch.object(sys,'path',list(sys.path)),patch.object(sys,'stdout',SimpleNamespace(buffer=output)):
                        exec(compile(command[4],'<supervisor-context-child>','exec'),{})
                    return SimpleNamespace(returncode=0,stdout=output.getvalue())
                with patch.object(c.subprocess,'run',side_effect=invoke):
                    context=c.supervisor_context(Path('/verified/package'),{'runtime_python':{'path':'bin/python3'}},
                                                 path,value,os.getuid(),os.getgid())
                self.assertEqual(context,expected);self.assertEqual(path.read_bytes(),raw)
                self.assertEqual(context.get('execution_overlay'),None if overlay is None else overlay['execution_store'])

    def test_missing_package_evidence_fails_before_mutation_or_native_inspection(self):
        system=SimpleNamespace(path=lambda value:value,allowed_owners=frozenset({0}));state={};saved={'transaction':'original-update'}
        locator={'layout':{'host_root':'/retained/host'},'accounts':{'host':{'uid':1001}},'native_group':{'gid':1002}}
        with patch.object(c,'present',return_value=False), \
             patch.object(i,'file_bytes',return_value=c.canonical({})), \
             patch.object(c,'supervisor_context',return_value={}), \
             patch.object(c,'load_release_profile',side_effect=ValueError('completion_profile_unavailable')), \
             patch.object(c,'inspect_owners') as inspect,patch.object(i,'checkpoint') as checkpoint, \
             self.assertRaisesRegex(ValueError,'completion_profile_unavailable'):
            c.lifecycle_prepare_stopped(system,state,saved,locator,{'activation_digest':c.sha({})},Path('/old'),{},Path('/new'),{},Mock())
        self.assertEqual(state,{});inspect.assert_not_called();checkpoint.assert_not_called()

    def test_prepared_original_resumes_without_replaying_native_admission(self):
        manifest={'fixture':True};marker={'phase':'prepared','owner_transaction':'original-update',
            'target_sha256':c.sha(manifest),'ready':{'path':'same-original-ready'}}
        system=SimpleNamespace(path=lambda value:value);frozen={'unchanged_original':True}
        with patch.object(c,'present',return_value=False),patch.object(c,'_prepared_handoff',return_value=frozen) as prepared, \
             patch.object(c,'load_release_profile') as profile,patch.object(c,'inspect_owners') as inspect:
            actual=c.lifecycle_prepare_stopped(system,{'completion_lifecycle':marker},{'transaction':'original-update'},
                {},{},Path('/old'),{},Path('/new'),manifest,Mock())
        self.assertIs(actual,frozen);profile.assert_not_called();inspect.assert_not_called();prepared.assert_called_once()

    def test_admin_funding_recovers_selected_plan_without_duplicate_admission(self):
        before=runtime_fixture()
        after=deepcopy(before)
        after['stores']['admin']={'owner':{'ref':'test-admin'},'peer':{}}
        after['book']={'path':'/original/new-book.json','sha256':'c'*64}
        manifest={'fixture':True}
        qualification={'source_sha256':'a'*64,'release_sha256':after['release']['sha256'],
                       'measurement_sha256':'b'*64}
        original={'before_hex':None,'identity':None,'successor':after,'qualification':qualification,
                  'original_qualification':qualification,'provision':{'plan':{},'ready':{}}}
        state={'completion_lifecycle':{'phase':'complete','layout':{'ledger':'previous'}}}
        saved={'review':{'transaction_id':'test-transaction','policy_sha256':'a'*64,
                         'policy':{'installation':{'helper':after['stores']['admin']['owner']}}}}
        binding={'activation_digest':before['activation']['sha256']}
        receipt={'enabled':False,'policy_sha256':'a'*64,'floor':{'sequence':0,'digest':'b'*64}}

        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'completion-runtime.json'
            path.write_bytes(c.canonical(before))
            initial={'before_hex':path.read_bytes().hex(),'identity':c.identity(path.lstat())}
            system=SimpleNamespace(path=lambda value:path if value==c.RUNTIME else Path(tmp)/Path(value).name)
            def allocate(*args,**kwargs):
                self.assertEqual(kwargs['admin_genesis']['originals'],[])
                self.assertEqual(kwargs['admin_genesis']['floor'],receipt['floor'])
                state['completion_lifecycle']={'phase':'prepared'}
                return original
            def publish(path,old,new,system,*,token,check,mode):
                check()
                self.assertEqual(path.read_bytes(),old)
                path.write_bytes(new)
                raise ValueError('fixture_lost_publication_ack')
            def finish(*args):
                state['completion_lifecycle']['phase']='complete'
            with patch.object(c,'setup_runtime',return_value=initial), \
                 patch.object(c,'lifecycle_prepare_stopped',side_effect=allocate) as allocate, \
                 patch.object(c,'lifecycle_finish_stopped',side_effect=finish) as finish, \
                 patch.object(i,'file_bytes',side_effect=lambda path,*args,**kwargs:path.read_bytes()), \
                 patch.object(i,'checkpoint'),patch.object(i,'atomic_new_file'), \
                 patch.object(i,'replace_managed_file',side_effect=publish) as publish:
                with self.assertRaisesRegex(ValueError,'fixture_lost_publication_ack'):
                    c.fund_disabled_admin(system,state,saved,{},binding,Path('/release'),manifest,receipt,Mock())
                c.fund_disabled_admin(system,state,saved,{},binding,Path('/release'),manifest,receipt,Mock())
                c.fund_disabled_admin(system,state,saved,{},binding,Path('/release'),manifest,receipt,Mock())
                allocate.assert_called_once()
                publish.assert_called_once()
                finish.assert_called_once()
                self.assertIn('admin',json.loads(path.read_bytes())['stores'])

    def test_other_update_cannot_take_over_prepared_original(self):
        marker={'phase':'prepared','owner_transaction':'first','target_sha256':c.sha({}),'ready':{}}
        with patch.object(c,'present',return_value=False),self.assertRaisesRegex(ValueError,'completion_original_lifecycle_required'):
            c.lifecycle_prepare_stopped(SimpleNamespace(path=lambda value:value),{'completion_lifecycle':marker},
                {'transaction':'second'},{},{},Path('/old'),{},Path('/new'),{},Mock())

    def test_missing_retained_selector_never_creates_second_book(self):
        marker={'phase':'complete','transaction':'original-funding','owner_transaction':'old-update'}
        state={'completion_lifecycle':marker};original=deepcopy(state)
        with patch.object(c,'present',return_value=False),patch.object(c,'load_release_profile') as profile, \
             patch.object(i,'checkpoint') as checkpoint,self.assertRaisesRegex(ValueError,'completion_retained_selector_missing'):
            c.lifecycle_prepare_stopped(SimpleNamespace(path=lambda value:value),state,{'transaction':'new-update'},
                {},{},Path('/old'),{},Path('/new'),{},Mock())
        self.assertEqual(state,original);profile.assert_not_called();checkpoint.assert_not_called()

    def test_ready_checkpoint_resume_preserves_actual_stopped_host_projection(self):
        manifest={'platform':'linux-x86_64-glibc','runtime_host_contract':{'schema':'climax.linux-runtime-abi/1','sha256':'a'*64},
                  'host_dependencies':[{'path':'/build-host/libc.so','sha256':'b'*64}]}
        target=c.sha(manifest);runtime=runtime_fixture();runtime['release']['sha256']=target
        runtime['host_runtime']=manifest['host_dependencies']
        receipt={'schema':'climax.linux-runtime-host/1','platform':manifest['platform'],'manifest_sha256':target,
                 'contract_sha256':'a'*64,'dependencies':[{'path':'/actual-host/libc.so','sha256':'c'*64,'identity':{}}]}
        plan_ref={'path':'/original-plan','sha256':'1'*64};ready_ref={'path':'/original-ready','sha256':'2'*64}
        runtime_ref={'path':'/original-runtime','sha256':c.sha(runtime)}
        qualification={'source_sha256':'d'*64,'release_sha256':target,'measurement_sha256':'e'*64}
        records={'/original-plan':({'policy':{'qualification':qualification}},plan_ref),
                 '/original-ready':({'plan':plan_ref,'runtime':runtime_ref,'transaction_id':'original-completion'},ready_ref),
                 '/original-runtime':(runtime,runtime_ref)}
        class Record:
            def __init__(self,path,schema,stack):self.value,self.reference=records[str(path)]
        marker={'phase':'prepared','owner_transaction':'original-update','transaction':'original-completion',
                'target_sha256':target,'ready':ready_ref,'plan':plan_ref}
        saved={'transaction':'original-update','runtime_host':receipt}
        with patch.object(c,'present',return_value=False),patch.object(c,'RootRecord',Record),patch.object(c,'validate'), \
             patch.object(c,'inspect_owners') as inspect:
            result=c.lifecycle_prepare_stopped(SimpleNamespace(path=lambda value:value),{'completion_lifecycle':marker},saved,
                {},{},Path('/old'),{},Path('/new'),manifest,Mock())
        self.assertEqual(result['successor']['host_runtime'],[{'path':'/actual-host/libc.so','sha256':'c'*64}])
        self.assertEqual(runtime['host_runtime'],manifest['host_dependencies'])
        inspect.assert_not_called()


class MigratedRuntimeTests(unittest.TestCase):
    """Real immutable bytes and origin links; native Book validation modeled."""
    def setUp(self):
        import installer_state_adapter as adapter
        import legacy_storage_maintenance as native
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        config=self.root/'etc/climax';config.mkdir(parents=True)
        self.system=SimpleNamespace(path=lambda value:self.root/str(value).lstrip('/'),installer_lease_check=Mock())
        self.locator={'layout':{'host_root':'/var/lib/climax/host'},'accounts':{'host':{'uid':1001}}}
        self.images={'bin/climax-workload-launcher':'c'*64,'bin/climax-broker-service':'f'*64,'bin/climax-supervisor-service':'a'*64}
        self.manifest={'files':[{'path':path,'sha256':sha} for path,sha in self.images.items()],
                       'host_dependencies':[{'path':'/usr/lib/libc.so','sha256':'e'*64}]}
        selected=c.sha(self.manifest);self.release=Path('/opt/climax/releases')/selected
        active={'current':selected};self.activation_sha=c.sha(active)
        self.binding={'release':selected,'activation_digest':self.activation_sha}
        activation=self.system.path('/var/lib/climax/host/lifecycle/activation.json')
        activation.parent.mkdir(parents=True);activation.write_bytes(c.canonical(active))
        qualification={'source_sha256':'1'*64,'release_sha256':selected,'measurement_sha256':'2'*64}
        self.files={}
        def record(name,value):
            path=config/name;raw=c.canonical(value);path.write_bytes(raw);path.chmod(0o444);self.files[path]=raw
            return {'custody':'climax.root-custody-record/1','path':str(path),'sha256':c.sha(value),
                    'identity':{key:val for key,val in c.identity(path.lstat()).items() if key!='bytes'}}
        self.record=record
        initial_book={'schema':'climax.completion-capacity/1','qualification':qualification,'profiles':[{'route':'ordinary'}],
                      'stores':[{'name':'broker','database':{'allocation_model':'broker-legacy-append/1'}},
                                {'name':'supervisor','database':{'allocation_model':None}}]}
        first=record('completion-install-original.book.json',initial_book)
        initial_runtime=runtime_fixture();initial_runtime['book']=c.short(first)
        initial_runtime['release']={'manifest_path':str(self.release/'manifest.json'),'sha256':selected}
        original=record('completion-install-original.runtime.json',initial_runtime)
        initial_plan={'path':str(config/'original-plan.json'),'sha256':'3'*64}
        ready=record('completion-install-original.ready.json',{'schema':'climax.completion-install-ready/1',
            'transaction_id':'first-funding','plan':initial_plan,'book':first,'runtime':original})
        record('completion-install-original.result.json',{'schema':'climax.completion-install-result/1',
            'transaction_id':'first-funding','plan':initial_plan,'book':first,'runtime':original,'ready':ready})
        transaction='update-retained-migration';stem='broker-migration-'+transaction;intent_path=config/(stem+'.json')
        prepared=deepcopy(initial_book)
        prepared['stores'] += [{'name':name,'retained':True} for name in ('candidate','archive','inspection')]
        prepared['profiles'].append({'name':'retained-migration','route':'migration','original_grant':True})
        transition=record(stem+'.contract-prepare.json',{'schema':'climax.completion-contract-transition/1',
            'kind':'prepare_migration','transaction_id':transaction,'intent_path':str(intent_path),
            'contract_sha256':c.sha(prepared),'bridge':None})
        prepared['predecessor']={'policy':first,'transition':transition}
        prepared_ref=record(stem+'.book-prepare.json',prepared)
        bridge=record(stem+'.bridge.json',{'schema':'climax.broker-store-migration-bridge/1','transaction_id':transaction})
        selected_book=deepcopy(prepared);selected_book.pop('predecessor')
        selected_book['stores'][0]['database']['allocation_model']='broker-migrated-preallocated/1'
        transition=record(stem+'.contract-select.json',{'schema':'climax.completion-contract-transition/1',
            'kind':'select_migration','transaction_id':transaction,'intent_path':str(intent_path),
            'contract_sha256':c.sha(selected_book),'bridge':bridge})
        selected_book['predecessor']={'policy':prepared_ref,'transition':transition}
        self.book_ref=record(stem+'.book-select.json',selected_book);self.book=selected_book
        plan=record(stem+'.plan.json',{'schema':'climax.broker-storage-migration-plan/1','transaction_id':transaction,
            'expected':{'book':c.short(first)},'qualification':qualification,'runtime':initial_runtime})
        intent=record(stem+'.json',{'schema':'climax.broker-migration-intent/1','transaction_id':transaction,
                                  'capacity':{'policy':prepared_ref}})
        request={'transaction_id':transaction,'current':selected}
        record(stem+'.activation.json',{'schema':'climax.broker-migration-activation/1','intent':intent,'bridge':bridge,'request':request})
        template=deepcopy(initial_runtime);template['book']=c.short(self.book_ref)
        record(stem+'.runtime-template.json',template)
        self.runtime=deepcopy(template);self.runtime['activation']['sha256']=self.activation_sha
        self.runtime_ref=record('completion-runtime.json',self.runtime)
        result={'transaction_id':transaction,'release':selected,'activation_digest':self.activation_sha}
        self.completion_path=config/(stem+'.completion.json')
        record(stem+'.completion.json',{'schema':'climax.broker-storage-migration-result/1','phase':'M6',
            'old_history_retained':True,'transaction_id':transaction,'intent':intent,'plan':plan,'bridge':bridge,
            'book':self.book_ref,'activation_sha256':self.activation_sha,'result':result,
            'native_receipt_sha256':c.sha({'request':request,'result':result}),'runtime_sha256':c.sha(self.runtime)})
        class Record:
            def __init__(self,path,schema,stack):
                self.path=Path(path);self.raw=self.path.read_bytes();self.value=json.loads(self.raw)
                if self.value.get('schema')!=schema:raise ValueError('fixture_schema')
                self.reference={'custody':'climax.root-custody-record/1','path':str(self.path),'sha256':c.sha(self.value),
                    'identity':{key:val for key,val in c.identity(self.path.lstat()).items() if key!='bytes'}}
            def check(self):
                if self.path.read_bytes()!=self.raw:raise ValueError('fixture_record_changed')
        @contextmanager
        def code(*args):yield SimpleNamespace(check=lambda *args:self.manifest)
        self.native_status=native.status
        self.status=Mock(return_value={'runtime':self.runtime_ref,'book':self.book_ref,'floors_verified':True})
        for patcher in (patch.object(c,'RootRecord',Record),patch.object(c,'present',return_value=False),
                        patch.object(i,'installed_code_scope',code),patch.object(adapter,'require_storage_command_contract'),
                        patch.object(i,'file_bytes',side_effect=lambda path,*args,**kwargs:Path(path).read_bytes()),
                        patch.object(native,'status',self.status)):
            patcher.start();self.addCleanup(patcher.stop)

    def candidate(self,*,changed_image=False):
        release=self.root/'candidate';(release/'provenance').mkdir(parents=True)
        source=c.canonical({'fixture_source_revision':'next'});path=release/'provenance/source.json'
        path.write_bytes(source);path.chmod(0o444)
        manifest=deepcopy(self.manifest)
        manifest['files'].append({'path':'provenance/source.json','sha256':i.digest(source),'bytes':len(source),'mode':0o444})
        if changed_image:manifest['files'][1]['sha256']='9'*64
        return release,manifest

    def test_transition_only_invokes_the_original_bound_status_reader(self):
        import legacy_storage_maintenance as native
        import subprocess
        # Run the real request builder with just the process boundary stubbed.
        release,manifest=self.candidate()
        result={'schema':'climax.storage-status/1',**self.status.return_value}
        self.status.side_effect=self.native_status
        with patch.object(native.subprocess,'run',return_value=subprocess.CompletedProcess(
                [],0,c.canonical(result))) as run:
            c.setup_runtime_transition(self.system,self.locator,self.binding,self.release,self.manifest,release,manifest)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0],[str(self.release/'bin/climax-workload-launcher'),'--completion-installer'])
        self.assertEqual(run.call_args.kwargs['input'],c.canonical({'action':'status'}))
        self.assertEqual(run.call_args.kwargs['extra_groups'],[])
        entry=next(row for row in self.manifest['files'] if row['path']=='bin/climax-workload-launcher')
        entry['sha256']=i.digest(b'different launcher')
        self.status.reset_mock()
        self.status.side_effect=AssertionError('changed launcher invoked')
        with self.assertRaisesRegex(ValueError,'completion_setup_runtime_changed'):
            c.setup_runtime_transition(self.system,self.locator,self.binding,self.release,self.manifest,release,manifest)
        self.status.assert_not_called()

    def test_completed_migration_reuses_original_contract_for_code_only_update(self):
        before={path:path.read_bytes() for path in self.files};release,manifest=self.candidate()
        saved=c.setup_runtime_transition(self.system,self.locator,self.binding,self.release,self.manifest,release,manifest)
        self.status.assert_called_once()
        self.assertEqual(saved['successor']['book'],c.short(self.book_ref))
        self.assertEqual(c._runtime_contract(saved['successor']),c._runtime_contract(self.runtime))
        _,after,certificate=c._handoff_documents(saved,'8'*64)
        self.assertEqual(json.loads(after)['book'],c.short(self.book_ref));self.assertIsNotNone(certificate)
        self.assertEqual({path:path.read_bytes() for path in before},before)
        self.assertEqual(len(self.book['stores']),5);self.assertEqual(self.book['profiles'][-1]['route'],'migration')

    def test_changed_native_migrated_candidate_requires_full_contract_evidence(self):
        release,manifest=self.candidate(changed_image=True)
        with patch.object(c,'load_release_profile') as ordinary_profile, \
             self.assertRaisesRegex(ValueError,'completion_migrated_candidate_evidence_required'):
            c.setup_runtime_transition(self.system,self.locator,self.binding,self.release,self.manifest,release,manifest)
        ordinary_profile.assert_not_called()

    def test_source_defaults_require_maintenance_growth_per_owner_after_migration(self):
        import completion_profile_source as source
        # Recipe arithmetic only. The actual grant and spent portion remain
        # native evidence requirements, independent of free filesystem space.
        images=dict(self.images,**{'bin/climax-admin-launcher':'7'*64})
        files=[dict(path=path,sha256=digest) for path,digest in source.SOURCE_PINS.items()]
        for target in ('linux-x86_64-glibc','linux-aarch64-glibc'):
            def bounds(version):
                result=source.calculate({'files':files},'d'*64,images,target,'climax.broker-store/'+version)
                return {p['parts'][0]['store']:p for p in result['profiles'] if p['route']=='maintenance'}
            legacy,required=bounds('1'),bounds('2')
            c._covers_route(legacy['broker'],required['broker'])
            for role in ('supervisor','admin'):
                with self.subTest(target=target,role=role):
                    self.assertEqual(legacy[role]['parts'][0]['database_growth_bytes'],2457600)
                    self.assertEqual(required[role]['parts'][0]['database_growth_bytes'],26599424)
                    with self.assertRaisesRegex(ValueError,'completion_candidate_maintenance_extension_required'):
                        c._covers_route(legacy[role],required[role])

    def test_changed_migrated_binary_checks_each_funded_role_and_recovery_window(self):
        # Input after native predecessor, grant and extent validation. Existing
        # M6 tests above exercise the actual immutable record references.
        profile=profile_fixture(administrative=True)
        book=deepcopy(self.book);runtime=deepcopy(self.runtime)
        book['max_owners']=limit=profile['max_owners']
        book['profiles']=deepcopy(profile['profiles'])+[book['profiles'][-1]]
        book['stores'].append({'name':'admin'})
        runtime['profiles']={'ordinary':'ordinary','admin':'admin'}
        runtime['stores']['admin']={'owner':{'ref':'existing-helper','store_generation':4},
                                   'maintenance':{'original':{'operation_id':'original-admin'}}}
        observed={}
        for index,(name,spec) in enumerate(profile['stores'].items()):
            db=spec['database'];identity={'dev':42,'ino':index+1}
            store=next(s for s in book['stores'] if s['name']==name)
            store.update(limits=spec['limits'],image_limit_bytes=spec['image_limit_bytes'],
                         database=dict(db,identity=identity,page_size=4096))
            physical=c.physical_bounds(name,db['max_bytes'],profile['broker_format'])
            scratch=dict(physical,source_files=deepcopy(physical['files']))
            if name=='broker':
                store['database']['allocation_model']='broker-migrated-preallocated/1'
                scratch['source_files']['MIGRATION']=16384
            before=runtime['stores'][name];before.update(spec,scratch=scratch)
            before['maintenance']['profile']='maintenance-'+name
            observed[name]=dict(actual=dict(identity=identity,bytes=48*1024**2),remaining=db['write_bytes'])
        status=dict(floors_verified=True,database_observation=dict(observed=observed),
                    book_occupancy=dict(owner_limit=limit,occupied_owner_slots=4,
                                        available_owner_slots=limit-4,retired_owner_slots=1))
        # The original broker route grant included append growth. It remains
        # conserved after migration and cannot cover a different owner.
        book['profiles'][0]['parts'][0]['database_growth_bytes']=65536
        before=deepcopy((book,runtime,status))
        self.assertTrue(c.profile_covers_book(profile,book,runtime,status=status))
        self.assertEqual((book,runtime,status),before)
        for key in ('admin','archive','page','pool','wal','scratch','minimum','maintenance','identity','database','slots','refusal'):
            subject,selected,proof=deepcopy(before)
            broker=selected['stores']['broker']['scratch']
            owner=proof['database_observation']['observed']['broker']
            if key=='admin':subject['stores'].pop()
            if key=='archive':subject['stores'].remove(next(s for s in subject['stores'] if s['name']=='archive'))
            if key=='page':owner['actual']['bytes']+=1
            if key=='pool':owner['actual']['bytes']-=4096
            if key=='wal':broker['files']['broker.sqlite3-wal']-=4096
            if key=='scratch':broker['source_files'].pop('MIGRATION')
            if key=='minimum':subject['profiles'][0]['completion_minimum']['parts'][0]['inodes']-=1
            if key=='maintenance':subject['profiles'][-2]['parts'][0]['database_growth_bytes']=0
            if key=='identity':owner['actual']['identity']={'dev':41,'ino':1}
            if key=='database':proof['database_observation']['observed']['supervisor']['remaining']=128*1024**2
            if key=='slots':proof['book_occupancy']['available_owner_slots']+=1
            if key=='refusal':proof['database_observation']={'refusal':'capacity_database_checkpoint_required'}
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'completion_candidate_'):
                c.profile_covers_book(profile,subject,selected,status=proof)
        self.assertEqual((book,runtime,status),before)

    def test_unfinished_migration_or_native_chain_refusal_never_authorizes_reuse(self):
        value=json.loads(self.completion_path.read_bytes());value['phase']='M5'
        self.completion_path.chmod(0o600);self.completion_path.write_bytes(c.canonical(value));self.completion_path.chmod(0o444)
        with self.assertRaisesRegex(ValueError,'completion_completed_migration_changed'):
            c.setup_runtime(self.system,self.locator,self.binding,self.release,self.manifest)
        self.status.assert_not_called()
        self.completion_path.chmod(0o600);self.completion_path.write_bytes(self.files[self.completion_path]);self.completion_path.chmod(0o444)
        self.status.side_effect=ValueError('capacity_original_profile_changed')
        with self.assertRaisesRegex(ValueError,'capacity_original_profile_changed'):
            c.setup_runtime(self.system,self.locator,self.binding,self.release,self.manifest)
        self.assertEqual({path:path.read_bytes() for path in self.files},self.files)


class HelperDiagnosticTests(unittest.TestCase):
    """Real bounded pipes and diagnostic drain; native executable is modeled."""
    def invoke(self,stderr,*,stdout=b'',exit_code=1):
        native_popen=subprocess.Popen
        script='import os,sys;sys.stdin.buffer.read();os.write(2,'+repr(stderr)+');os.write(1,'+repr(stdout)+');sys.exit('+str(exit_code)+')'
        def launch(command,**kwargs):
            self.assertEqual(command,['/verified/package/bin/climax-workload-launcher','--completion-installer'])
            for key in ('user','group','extra_groups'):kwargs.pop(key)
            return native_popen([sys.executable,'-I','-B','-c',script],**kwargs)
        with tempfile.TemporaryFile() as lock,patch.object(c.subprocess,'Popen',side_effect=launch):
            return c._completion_helper(Path('/verified/package'),{'action':'fixture'},lock.fileno(),
                                        seconds=3,failure='completion_allocator_unavailable')

    def test_approved_allocation_contract_and_errno_labels_survive(self):
        for text,code in [('capacity_physical_allocation','capacity_physical_allocation'),
                          ('capacity_original_profile_changed','capacity_original_profile_changed'),
                          ('capacity_filesystem_uuid_unavailable','capacity_filesystem_uuid_unavailable'),
                          ('No space left on device (os error 28)','completion_storage_space_required'),
                          ('Disk quota exceeded (os error 122)','completion_storage_quota_required'),
                          ('Operation not supported (os error 95)','completion_storage_filesystem_unsupported')]:
            with self.subTest(code=code),self.assertRaisesRegex(ValueError,'^'+code+'$'):
                self.invoke(('climax workload launcher refused: '+text+'\n').encode())

    def test_unknown_malicious_and_oversized_stderr_remains_private(self):
        allowed=b'climax workload launcher refused: capacity_physical_allocation\n'
        for raw in (b'/private/secret-token\n',b'climax workload launcher refused: unknown\n',
                    allowed+b'/private/secret-token\n',b'/private/secret-token\n'+allowed,
                    b'{"error":"capacity_physical_allocation","secret":"private"}\n',
                    b'x'*5000+allowed,allowed.replace(b'capacity_',b'\x1b[31mcapacity_'),allowed.rstrip(b'\n')):
            with self.subTest(raw=raw[:60]),self.assertRaisesRegex(ValueError,'^completion_allocator_unavailable$'):
                self.invoke(raw)

    def test_bounded_success_keeps_private_stderr_out_of_result(self):
        self.assertEqual(self.invoke(b'/private/secret-token\n',stdout=b'{"verified":true}',exit_code=0),b'{"verified":true}')


class GuardResumeTests(unittest.TestCase):
    """Real selected root/journal; protected native plan reads are modeled."""
    def setUp(self):
        import installer_state_adapter as adapter
        import installer_storage as engine
        import installer_storage_migration as migration
        from test_install import FixtureSystem,secure_temporary_directory
        self.temp=secure_temporary_directory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.system=FixtureSystem(self.root)
        self.path=self.system.path(i.CONFIG/'install-transaction.json');self.path.parent.mkdir(parents=True,mode=0o700)
        self.database=self.path.with_name(migration.DATABASE)
        self.transaction='completion-retained-original';self.plan_ref={'path':'/immutable-original-plan','sha256':'a'*64}
        self.marker={'owner':'cohort','owner_transaction':'original-update','transaction':self.transaction,
                     'plan':self.plan_ref,'phase':'provisioning'}
        state={'schema':'climax.install-transaction/1','journal_revision':1,'completion_lifecycle':self.marker}
        raw=c.canonical(state);identity={'migration_id':'b'*32,'legacy_sha256':c.sha(state)}
        with engine.Store.create(self.database,self.system.installer_lease_check,owner_uid=os.getuid()) as store:
            with store.write(0) as writer:
                writer.bind_database_identity(**identity);adapter.import_legacy(writer,state,identity,raw)
        self.path.write_bytes(migration.selector_bytes(identity,1));self.path.chmod(0o600)
        self.leases=[]
        @contextmanager
        def lease(**kwargs):self.leases.append(kwargs);yield
        self.system.lease=lease
        guard={'schema':'climax.completion-install-guard/1','transaction_id':self.transaction,'plan':self.plan_ref}
        self.guard=guard
        plan={'transaction_id':self.transaction}
        plan_ref=self.plan_ref
        class Record:
            def __init__(self,path,schema,stack):
                self.value=guard if schema=='climax.completion-install-guard/1' else plan
                self.reference=plan_ref
            def check(self):pass
        for patcher in (patch.object(c,'RootRecord',Record),patch.object(c,'validate'),
                        patch.object(c,'present',side_effect=lambda path:
                            path==self.system.path(c.GUARD) or path.exists() or path.is_symlink())):
            patcher.start();self.addCleanup(patcher.stop)

    def test_settled_selected_root_resumes_only_exact_original_guard(self):
        with c.lifecycle_lease(self.system):
            self.assertEqual(self.system.completion_transaction,self.transaction)
        self.assertEqual(self.leases,[{'migration':self.transaction}])
        self.assertIsNone(self.system.completion_transaction)
        self.assertEqual(c._lifecycle_marker(self.system),self.marker)
        with patch.object(c,'_lifecycle_marker',return_value=dict(self.marker,transaction='foreign')):
            with self.assertRaisesRegex(ValueError,'completion_original_lifecycle_required'):
                with c.lifecycle_lease(self.system):self.fail('foreign guard entered')
        self.assertEqual(len(self.leases),1)

    def test_guarded_hot_replay_requires_approved_owner_before_original_writes(self):
        from test_installer_checkpoint import CheckpointTests
        fixture=CheckpointTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        fixture.system.lease=self.system.lease
        state=fixture.state();state['completion_lifecycle']=self.marker
        i.checkpoint(fixture.path,state,fixture.system)
        guard=fixture.system.path(c.GUARD);guard.write_bytes(c.canonical(self.guard));guard.chmod(0o444)
        fixture.crash('hot')
        original={p:p.read_bytes() for p in (fixture.path,fixture.database,fixture.pending,fixture.journal,guard)}
        def refuse(state):
            self.assertEqual(state['completion_lifecycle'],self.marker)
            raise ValueError('approval_changed')
        for admin,callback,error in ((False,None,'completion_original_lifecycle_required'),
                                     (True,refuse,'completion_original_lifecycle_required'),
                                     (False,refuse,'approval_changed')):
            with self.subTest(error=error,admin=admin),self.assertRaisesRegex(ValueError,error):
                with c.lifecycle_lease(fixture.system,administrative=admin,admit_replayed_state=callback):
                    self.fail('unapproved replay')
            self.assertEqual({p:p.read_bytes() for p in original},original)
            self.assertIsNone(fixture.system.completion_transaction)
        admitted=[]
        with c.lifecycle_lease(fixture.system,admit_replayed_state=lambda state:admitted.append(state['completion_lifecycle'])):
            self.assertEqual(fixture.state()['completion_lifecycle'],self.marker)
            self.assertEqual(fixture.system.completion_transaction,self.transaction)
        self.assertEqual(admitted,[self.marker])
        self.assertEqual(guard.read_bytes(),original[guard]);fixture.assert_clean()

    def test_guard_retired_pending_without_original_admission_is_read_only(self):
        from test_installer_checkpoint import CheckpointTests
        fixture=CheckpointTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        fixture.system.lease=self.system.lease;fixture.crash('hot')
        before={p:p.read_bytes() for p in (fixture.path,fixture.database,fixture.pending,fixture.journal)}
        with self.assertRaisesRegex(ValueError,'completion_original_lifecycle_required'):
            with c.lifecycle_lease(fixture.system):self.fail('unowned replay')
        self.assertEqual({p:p.read_bytes() for p in before},before)
        self.assertIsNone(fixture.system.completion_transaction)

    def test_installation_application_entries_resume_the_original_guard(self):
        import operator_service as api
        import setup
        guard={'schema':'climax.completion-install-guard/1','transaction_id':self.transaction,
               'plan':self.plan_ref,'installer_lease':{'path':'/retained-installer-lock'}}
        guard_path=self.system.path(c.GUARD)
        guard_path.write_bytes(c.canonical(guard));guard_path.chmod(0o444)
        original={path:path.read_bytes() for path in (self.path,self.database,guard_path)}
        @contextmanager
        def lease(**kwargs):
            self.leases.append(kwargs)
            # Only the outer OS lock is modeled. The real guard requires the
            # authenticated original transaction before any application action.
            i.System.completion_install_guard(self.system,kwargs.get('migration') or
                                             getattr(self.system,'completion_transaction',None))
            yield
        self.system.lease=lease
        def resumed(system,**kwargs):
            self.assertIs(system,self.system)
            self.assertEqual(system.completion_transaction,self.transaction)
            self.assertFalse(kwargs['interactive'])
            return {'status':'original-resumed'}
        waiting={'setup':{'waiting':{'kind':'approval','step':'resources',
                                    'review':{'approval_token':'original-approval'}}},
                 'guided_reactivation':{'plan':{'original':'plan'},'approval':'original-approval'}}
        def retained(plan,approval,system):
            self.assertEqual(plan,{'original':'plan'});self.assertEqual(approval,'original-approval')
            return resumed(system,interactive=False)
        with patch.object(setup,'resume',side_effect=resumed), \
             patch.object(setup,'run_setup',side_effect=resumed), \
             patch.object(setup,'resources') as resources, \
             patch.object(setup,'apply_reactivation',side_effect=retained), \
             patch.object(setup,'load_state',return_value=waiting):
            actions=(lambda:api.installation_resume(self.system),
                     lambda:api.installation_apply({'original':'plan'},'original-approval',self.system),
                     lambda:api.installation_approve('original-approval',self.system),
                     lambda:api.retained_apply({'original':'plan'},'original-approval',self.system),
                     lambda:api.retained_resume(self.system))
            for action in actions:
                self.assertEqual(action(),{'status':'original-resumed'})
                self.assertIsNone(self.system.completion_transaction)
            resources.assert_called_once_with({'original':'plan'},'original-approval',self.system)
        self.assertEqual(self.leases,[{'migration':self.transaction}]*5)
        self.assertEqual({path:path.read_bytes() for path in original},original)

    def test_hot_installer_journal_refuses_before_lease_or_replay(self):
        program='''import io,os,sys
sys.path.insert(0,sys.argv[1]);import installer_storage as e
with e.Store.open_writer(sys.argv[2],lambda:None,owner_uid=os.getuid()) as store:
 store._db.execute('PRAGMA cache_size=2')
 with store.write(store.revision) as writer:
  raw=b'x'*(2*1024*1024);writer.put_blob(io.BytesIO(raw),len(raw),e.digest(raw))
  os._exit(77)
'''
        result=subprocess.run([sys.executable,'-I','-B','-c',program,str(Path(c.__file__).parent),str(self.database)],
                              capture_output=True,timeout=20)
        self.assertEqual(result.returncode,77,result.stderr)
        journal=Path(str(self.database)+'-journal');self.assertTrue(journal.exists())
        before={path:path.read_bytes() for path in (self.path,self.database,journal)}
        with self.assertRaisesRegex(ValueError,'completion_installer_checkpoint_recovery_required'):
            with c.lifecycle_lease(self.system):self.fail('unproven journal entered')
        self.assertEqual(self.leases,[])
        self.assertEqual({path:path.read_bytes() for path in before},before)


class NativeObservationPlanTests(unittest.TestCase):
    """Actual filesystem/header measurement with explicitly modeled replay."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.profile=profile_fixture();self.profile['broker_format']='climax.broker-store/1'
        self.profile['stores']['broker']['database'].update(write_bytes=4096,allocation_model='broker-legacy-append/1')
        for profile in self.profile['profiles']:
            for part in profile['parts']:
                if part['store']=='broker':part['database_growth_bytes']=8192 if profile['route']=='ordinary' else 4096
            for part in profile.get('completion_minimum',{}).get('parts',[]):
                if part['store']=='broker':part['database_growth_bytes']=4096
        c.validate_release_profile(self.profile)
        self.uid=os.getuid();self.gid=os.getgid();self.root_inodes=set()
        self.layout={'ledger':str(self.directory('ledger',root=True)),'usage':str(self.directory('usage',root=True)/'usage.journal'),
                     'inspection':str(self.directory('inspection')),'stores':{}}
        self.file(Path(self.layout['ledger'])/'writer.lock',b'',root=True)
        self.reports={};components={}
        for name in ('broker','supervisor'):
            data=self.directory(name+'-data');reserve=self.directory(name+'-reserve',root=True);scratch=self.directory(name+'-scratch')
            self.file(scratch/'writer.lock',b'');self.file(data/'writer.lock',b'')
            self.file(data/'FORMAT',b'climax.broker-store/1\n' if name=='broker' else b'synthetic-supervisor-format\n')
            database='broker.sqlite3' if name=='broker' else 'physical.sqlite3'
            with closing(sqlite3.connect(data/database)) as connection, connection:
                connection.execute('PRAGMA page_size=4096');connection.execute('CREATE TABLE fixture(value TEXT)')
            (data/database).chmod(0o600)
            floor={'revision':0,'sequence':0,'claims':0,'attempts':0,'digest':'0'*64} if name=='broker' else {'sequence':0,'digest':'0'*64}
            floor_path=self.root/(name+'-floor.json');self.file(floor_path,c.canonical(floor))
            owner={'ref':name,'generation':1,'store_uuid':name+'-retained','store_generation':1};components[name]=owner
            source={'root':c.identity(data.stat()),'files':{path.name:{'identity':c.identity(path.stat()),'sha256':'f'*64} for path in data.iterdir()}}
            observation={'used':{'events':0,'attempts':0,'exchanges':0},'originals':[]}
            if name=='broker':observation['head_bytes']=1024
            self.reports[name]={'owner':owner,'outcome':'compatible','floor':floor,'proof':{'floor':floor},
                                'source':source,'completion_observation':observation}
            self.layout['stores'][name]={'data':str(data),'reserve':str(reserve),'scratch':str(scratch),'floor':str(floor_path)}
        self.enrollment={'identity':{'host_ref':'same-host','host_generation':4},'components':components}
        self.locator={'layout':{'host_root':str(self.root)},'accounts':{'host':{'uid':self.uid}},'native_group':{'gid':self.gid}}
        self.manifest={'files':[{'path':name,'sha256':digest} for name,digest in self.profile['native_images'].items()],
                       'host_dependencies':[{'path':'/bound/libc.so','sha256':'f'*64}]}
        self.activation={'fixture':'activation'}
        self.binding={'release':'9'*64,'activation_digest':c.sha(self.activation)}
        self.capacity={'schema':'climax.installer-capacity/1','transaction':'original-completion','binding_sha256':'a'*64,
                       'filesystems':[{'key':'existing-filesystem','directory':str(self.root),'device':self.root.stat().st_dev,
                        'steps':[{'name':name,'bytes':32*1024**2,'inodes':128,'derivation_sha256':'f'*64}
                                 for name in ('capacity-root','capacity-inspection','capacity-finish')]}]}
        paths=[self.layout['ledger']]
        for location in self.layout['stores'].values():paths.extend(location[name] for name in ('data','reserve','scratch'))
        self.allocators={path:{'filesystem_uuid':'ab'*16,'device':Path(path).stat().st_dev,'filesystem_type':1,'allocation_unit':4096} for path in paths}
        native_identity=c.native_identity
        def modeled_root(info):
            result=native_identity(info)
            if info.st_ino in self.root_inodes:result.update(uid=0,gid=0)
            return result
        self.patch=patch.object(c,'native_identity',side_effect=modeled_root);self.patch.start();self.addCleanup(self.patch.stop)

    def directory(self,name,root=False):
        path=self.root/name;path.mkdir(mode=0o700)
        if root:self.root_inodes.add(path.stat().st_ino)
        return path

    def file(self,path,raw,root=False):
        path.write_bytes(raw);path.chmod(0o600)
        if root:self.root_inodes.add(path.stat().st_ino)

    def produce(self):
        return c.lifecycle_plan('original-completion',self.locator,self.binding,self.root/'candidate',self.manifest,
             self.activation,self.enrollment,self.profile,self.layout,self.capacity,self.reports,self.allocators)

    def test_layout_provisions_optional_admin_snapshot_with_root_custody(self):
        host=self.root/'host';(host/'state/broker').mkdir(parents=True)
        context=self.root/'supervisor';(context/'receipts').mkdir(parents=True)
        admin=self.root/'admin';admin.mkdir()
        locator={'layout':{'host_root':str(host)},'accounts':{'host':{'uid':1001}},'native_group':{'gid':1002}}
        # This pure layout test models a root-owned reservation parent on
        # the fixture mount, even on a rootless or separately mounted TMPDIR.
        lstat=Path.lstat
        def custodial_parent(path):
            info=lstat(path)
            if path!=self.root:return info
            return SimpleNamespace(st_dev=info.st_dev,st_mode=info.st_mode,st_uid=0,st_gid=0)
        with patch.object(c,'RUNTIME',self.root/'runtime.json'),patch.object(Path,'lstat',custodial_parent):
            ordinary=c.lifecycle_layout(locator,{'root':str(context)},'same-transaction')
            policy={'state_root':str(admin),'floor_path':str(admin/'floor.json')}
            full=c.lifecycle_layout(locator,{'root':str(context)},'same-transaction',admin_policy=policy)
            self.assertEqual(full,c.lifecycle_layout(locator,{'root':str(context)},'same-transaction',admin_policy=policy))
        self.assertNotIn('admin',ordinary['stores'])
        for name,location in full['stores'].items():
            directory=next(row for row in full['directories'] if row['path']==location['scratch'])
            self.assertEqual((directory['uid'],directory['gid'],directory['mode']),
                             (0,0,0o700) if name=='admin' else (1001,1002,0o700))
            self.assertNotEqual(location['scratch'],location['data'])
            if name!='admin':self.assertEqual(location,ordinary['stores'][name])

    def add_admin(self):
        # Real root-owned SQLite fixture; no installed service or selector.
        self.profile['stores']['admin']=deepcopy(self.profile['stores']['supervisor'])
        self.profile['native_images']['bin/climax-admin-launcher']='7'*64
        self.manifest['files'].append({'path':'bin/climax-admin-launcher','sha256':'7'*64})
        for source,name,route in [(next(p for p in self.profile['profiles'] if p['route']=='ordinary'),'admin','admin'),
                                  (next(p for p in self.profile['profiles'] if p['name']=='maintenance-supervisor'),'maintenance-admin','maintenance')]:
            profile=deepcopy(source);profile.update(name=name,route=route)
            for part in profile['parts']+profile.get('completion_minimum',{}).get('parts',[]):
                if part['store']=='supervisor':part['store']='admin'
            self.profile['profiles'].append(profile)
        data=self.directory('admin-data');reserve=self.directory('admin-reserve');scratch=self.directory('admin-scratch')
        for path in (data/'writer.lock',scratch/'writer.lock'):self.file(path,b'')
        with closing(sqlite3.connect(data/'helper.sqlite3')) as db, db:
            db.execute('CREATE TABLE fixture(value TEXT)')
        (data/'helper.sqlite3').chmod(0o600)
        floor=self.root/'admin-floor.json';self.file(floor,c.canonical({'sequence':0,'digest':'0'*64}))
        self.layout['stores']['admin']={'data':str(data),'reserve':str(reserve),'scratch':str(scratch),'floor':str(floor)}
        self.reports['admin']={'owner':{'ref':'admin','generation':1,'store_uuid':'admin-retained','store_generation':1},
            'floor':json.loads(floor.read_bytes()),'used':{'events':0,'attempts':0,'exchanges':0},'originals':[]}
        for path in (data,reserve,scratch):self.allocators[str(path)]=dict(next(iter(self.allocators.values())))

    @unittest.skipUnless(os.geteuid()==0,'requires isolated root-owned native filesystem fixture')
    def test_admin_snapshot_is_published_with_existing_physical_funding(self):
        self.add_admin();result=self.produce();self.assertEqual(result,self.produce())
        runtime=result['plan']['runtime']['stores']['admin']
        book=next(row for row in result['plan']['policy']['stores'] if row['name']=='admin')
        snapshot=runtime['scratch'];self.assertEqual(snapshot['database'],'helper.sqlite3')
        for name in ('source','directory','gate'):
            self.assertEqual(snapshot[name]['identity'],c.native_identity(Path(snapshot[name]['path']).lstat()))
            self.assertEqual((snapshot[name]['identity']['uid'],snapshot[name]['identity']['gid']),(0,0))
        self.assertEqual(snapshot['filesystem'],book['mount'])
        self.assertGreaterEqual(runtime['write_bytes'],2*sum(snapshot['files'].values()))
        self.assertEqual(runtime['write_bytes'],self.profile['stores']['admin']['write_bytes'])
        funded={row['path']:row for row in book['auxiliary_files']}
        for name in ('helper.sqlite3','helper.sqlite3-wal','helper.sqlite3-shm','writer.lock'):
            row=funded[str(Path(snapshot['directory']['path'])/name)]
            self.assertEqual((row['uid'],row['gid'],row['mode']),(0,0,0o100600))
        self.assertEqual(sum(p['name']=='maintenance-admin' for p in result['plan']['policy']['profiles']),1)

    @unittest.skipUnless(os.geteuid()==0,'requires isolated root-owned native filesystem fixture')
    def test_admin_snapshot_refuses_wrong_permissions_and_filesystem(self):
        self.add_admin();scratch=Path(self.layout['stores']['admin']['scratch']);scratch.chmod(0o750)
        with self.assertRaisesRegex(ValueError,'completion_scratch_custody'):self.produce()
        scratch.chmod(0o700);os.chown(scratch,1001,1002)
        try:
            with self.assertRaisesRegex(ValueError,'completion_scratch_custody'):self.produce()
        finally:os.chown(scratch,0,0)
        self.allocators[str(scratch)]['filesystem_uuid']='cd'*16
        with self.assertRaisesRegex(ValueError,'completion_scratch_custody'):self.produce()

    def test_plan_measures_existing_data_and_binds_candidate_without_switch(self):
        before=deepcopy(self.reports);result=self.produce();self.assertEqual(result,self.produce())
        plan=result['plan'];self.assertEqual(plan['expected_binding'],c.sha(self.binding))
        self.assertEqual(plan['runtime']['release']['sha256'],c.sha(self.manifest))
        self.assertEqual(plan['expected_activation'],self.binding['activation_digest'])
        self.assertEqual(plan['policy']['broker'],self.enrollment['components']['broker'])
        self.assertEqual(plan['native_observation_sha256'],c.sha(self.reports))
        self.assertEqual(plan['policy']['qualification']['measurement_sha256'],c.sha(result['measurement']))
        self.assertEqual(plan['policy']['legacy']['history_sha256'],c.sha(self.reports['broker']))
        self.assertGreater(result['measurement']['stores']['supervisor']['database_bytes'],0)
        self.assertEqual(self.reports,before)
        self.assertFalse((self.root/'completion-runtime.json').exists())

    def test_wal_checkpoint_pending_is_not_treated_as_empty_store(self):
        self.file(Path(self.layout['stores']['supervisor']['data'])/'physical.sqlite3-wal',b'unreplayed')
        with self.assertRaisesRegex(ValueError,'completion_original_checkpoint_required'):self.produce()

    def test_owner_bound_counts_retained_originals_before_plan_freeze(self):
        self.profile['max_owners']=3
        originals=[{'host':self.enrollment['identity'],'broker':self.enrollment['components']['broker'],
                    'operation_id':'retained-'+str(index),'route':'ordinary'} for index in range(2)]
        for report in self.reports.values():report['completion_observation']['originals']=deepcopy(originals)
        with self.assertRaisesRegex(ValueError,'completion_owner_limit'):self.produce()
        self.assertFalse((self.root/'completion-runtime.json').exists())

    def test_replay_binding_on_new_and_interrupted_plans(self):
        provision=object.__new__(c.Provision)
        provision.base=self.root/'plan.json'
        provision.tx='original-completion'
        provision.plan=SimpleNamespace(reference={'path':str(provision.base)})
        provision.record=Mock()
        provision.value={'native_observation_sha256':c.sha(self.reports)}
        provision.check_inventory(self.reports)
        provision.record.assert_not_called()
        with self.assertRaisesRegex(ValueError,'completion_native_source_changed'):
            provision.check_inventory({})
        inventory=provision.base.with_suffix('.inventory.json')
        inventory.touch()
        expected=dict(schema='climax.completion-install-inventory/1',transaction_id=provision.tx,
                      plan=provision.plan.reference,reports=self.reports)
        provision.check_inventory(self.reports)
        provision.record.assert_called_once_with('.inventory.json',expected)
        inventory.unlink()
        provision.record.reset_mock()
        provision.value={}
        provision.check_inventory(self.reports)
        provision.record.assert_called_once_with('.inventory.json',expected)

    def test_combined_native_reports_must_fit_the_replay_bound(self):
        for report in self.reports.values():report['retained_native_diagnostic']='x'*(c.LIMIT//2)
        self.assertTrue(all(len(c.canonical(report))<c.LIMIT for report in self.reports.values()))
        before=deepcopy(self.reports)
        with self.assertRaisesRegex(ValueError,'completion_original_inventory_bound'):self.produce()
        self.assertEqual(self.reports,before)

    def test_replaced_source_floor_or_allocator_refuses(self):
        original=deepcopy(self.reports)
        self.reports['broker']['source']['root']['ino']+=1
        with self.assertRaisesRegex(ValueError,'completion_native_source_changed'):self.produce()
        self.reports=original
        path=self.layout['stores']['supervisor']['data'];self.allocators[path]['filesystem_uuid']='cd'*16
        with self.assertRaisesRegex(ValueError,'completion_reserve_filesystem'):self.produce()
        self.allocators[path]['filesystem_uuid']='ab'*16
        self.file(Path(self.layout['stores']['supervisor']['floor']),c.canonical({'sequence':1,'digest':'1'*64}))
        with self.assertRaisesRegex(ValueError,'completion_native_floor'):self.produce()


if __name__=='__main__':unittest.main()
