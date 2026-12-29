"""Conditional diagnostic protocol and request-bound freshness, no native CPU claim."""
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import time
import types
import unittest
from unittest.mock import patch
from arch_gpt.personal_chatgpt import ConfigurationObservation
from arch_gpt.provider_ingress import ProviderRuntime,canonical,_Call


def projection():
    config={'schema':'climax.connection-settings/3',
        'native':{'uid':os.getuid()+1,'application':'one','application_generation':1,'request_timeout_ms':1000},
        'boundary':{'uid':os.getuid(),'context_digest':'','transport':'protected_http','audit_path':'/unused'},
        'connection':{'provider':'cloudflare_tunnel','instance':'one','generation':1,
            'endpoint':'https://example.test/native','listen':{'host':'127.0.0.1','port':8443}},
        'authentication':{'rules':{'adapter':'fixture'}}}
    commitment=deepcopy(config);del commitment['boundary']['context_digest']
    config['boundary']['context_digest']=hashlib.sha256(canonical({'schema':'climax.provider-connection-context/2','settings':commitment})).hexdigest()
    return {'schema':'climax.connection-projection/3','settings':config,
        'instance':{'generation':1,'exposure':'public','lifecycle':{'drain_timeout_ms':1000}}}


class Bridge:
    def __init__(self,p):
        self.calls=[];self.tag='a'*64;self.process=types.SimpleNamespace(poll=lambda:None)
        self.row=dict(projection=p,settings_digest=hashlib.sha256(canonical(p)).hexdigest(),revision=1,
            enabled=True,apply_requested=True,applied=True,error=None)
    def exchange(self,method,params):
        self.calls.append((method,deepcopy(params)))
        if method=='configuration/observe':
            if params['if_observation']==self.tag:return {'ok':dict(observation=self.tag,unchanged=True)}
            return {'ok':dict(observation=self.tag,unchanged=False,configuration=deepcopy(self.row))}
        if method=='configuration/read':return {'ok':deepcopy(self.row)}
        return {'ok':{'forwarded':True}}
    def close(self):pass


class ConfigurationObservationTests(unittest.TestCase):
    def test_initial_then_unchanged_returns_same_diagnostic_object(self):
        observation=ConfigurationObservation();row={'enabled':False,'error':'revoked'};calls=[]
        def exchange(method,params):
            calls.append((method,params))
            return dict(observation='a'*64,unchanged=True) if params['if_observation'] else dict(observation='a'*64,unchanged=False,configuration=row)
        self.assertIs(observation.read(exchange),row)
        for _ in range(200):self.assertIs(observation.read(exchange),row)
        self.assertFalse(observation.row['enabled']);self.assertEqual(observation.row['error'],'revoked')
        self.assertEqual(len(calls),201)
    def test_unknown_restart_and_error_clear_old_positive_facts(self):
        observation=ConfigurationObservation()
        observation.read(lambda *_:dict(observation='a'*64,unchanged=False,configuration={'enabled':True}))
        denied={'enabled':False,'error':'expired'}
        self.assertIs(observation.read(lambda *_:dict(observation='b'*64,unchanged=False,configuration=denied)),denied)
        self.assertEqual(observation.read(lambda *_:{'configuration_error':'config_missing'}),{'configuration_error':'config_missing'})
        self.assertIsNone(observation.tag);self.assertIsNone(observation.row)
        with self.assertRaises(ValueError):observation.read(lambda *_:dict(observation='b'*64,unchanged=True))
    def test_malformed_and_different_scope_never_reuse_positive_state(self):
        for value in [dict(observation='a'*64,unchanged=True),dict(observation='x',unchanged=False,configuration={}),
                      dict(observation='a'*64,unchanged=1),dict(observation='a'*64,unchanged=False,configuration={},extra=1)]:
            with self.subTest(value=value),self.assertRaises(ValueError):ConfigurationObservation().read(lambda *_:value)
        observation=ConfigurationObservation();observation.close()
        with self.assertRaises(ValueError):observation.read(lambda *_:None)
        observation=ConfigurationObservation()
        with patch.object(os,'getpid',return_value=os.getpid()+1),self.assertRaises(ValueError):observation.read(lambda *_:None)
    def test_provider_unchanged_has_no_projection_hash_or_full_deployment_check(self):
        p=projection();bridge=Bridge(p);runtime=ProviderRuntime(Path('.'),p,bridge=bridge)
        calls=[];runtime.deployment=types.SimpleNamespace(check=lambda:calls.append('full'),
            background_continuity=lambda:calls.append('continuity'),close=lambda:None)
        self.assertTrue(runtime.refresh_background_continuity())
        with patch('arch_gpt.provider_ingress.canonical',side_effect=AssertionError('unchanged projection serialized')):
            for _ in range(200):self.assertTrue(runtime.refresh_background_continuity())
        self.assertEqual(calls,['continuity']*201)
        self.assertEqual({x[0] for x in bridge.calls},{'configuration/observe'})
        call=_Call('fixture', time.monotonic()+2)
        self.assertEqual(runtime._dispatch({},'original-token',call),{'forwarded':True})
        self.assertTrue(call.attempted)
        self.assertEqual(calls[-1],'full');self.assertEqual(bridge.calls[-2][0],'configuration/read')
    def test_provider_keeps_denied_diagnostics_on_unchanged_and_request_reads_fresh(self):
        p=projection();bridge=Bridge(p);runtime=ProviderRuntime(Path('.'),p,bridge=bridge)
        self.assertTrue(runtime.refresh_background_continuity())
        bridge.tag='b'*64;bridge.row['error']='revoked';bridge.row['applied']=False
        self.assertFalse(runtime.refresh_background_continuity())
        for _ in range(10):self.assertFalse(runtime.refresh_background_continuity())
        self.assertFalse(runtime.health()['admission_ready'])
        before=len(bridge.calls)
        call=_Call('denied', time.monotonic()+2)
        with self.assertRaises(ValueError):runtime._dispatch({},'token',call)
        self.assertFalse(call.attempted)
        self.assertEqual([m for m,_ in bridge.calls[before:]],['configuration/read'])

if __name__=='__main__':unittest.main()
