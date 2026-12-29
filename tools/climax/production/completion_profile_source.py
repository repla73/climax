"""Calculated completion envelope for the admitted Linux separated owner.

This is a source calculation, never a measurement or a passing native test.
Every source premise is pinned. New source, another execution profile, admin
execution, or incompatible retained original bounds require new evidence.

The calculation follows existing charge classes. A native policy replacement
must not spend an original's completion credit merely because it cancels one
operation. Retained output from older, uncoalesced readers is checked by the
authenticated native inspector before this recipe can fund an existing owner.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from release_compatibility import need
from release_closure import canonical

SCHEMA = 'climax.completion-source-calculation/1'
EXECUTION_PROFILE = 'climax-separated-workload-verity-v1'
PLATFORMS = ('linux-x86_64-glibc', 'linux-aarch64-glibc')
PAGE = 4096
OVERFLOW_PAYLOAD = PAGE - 4
WIRE = 131072
CANONICAL = 1048576
IMAGE = 16 * CANONICAL
UINT = 9007199254740991
COMMANDS = 16
STREAM = 65536
CHUNK = 4096
ADMIN_CHUNK = 8192
ADMIN_EVENTS = 65_536
ADMIN_OWNERS = 256
ADMIN_CHECKPOINT = 24 * CANONICAL

# These ceilings are calculated from both pinned, recursively closed schemas.
# schema_bounds() independently reproduces them; tests require exact equality.
# Full policy snapshots are deliberately absent: they are not wire records and
# do not have the canonical wire ceiling.
RECORD_BYTES = {'owner': 546, 'component': 470, 'identity': 1797,
                't0': 29791, 't1': 3443, 'receipt': 2331,
                'consumption': 1347, 't2': 1749, 'prestart-evidence': 2038,
                'retry-claim': 265735, 'plan': WIRE, 'public-request': WIRE,
                'signed-evidence': WIRE, 'facts': 561}

# Exact non-Rust files included by every workspace Rust target, including
# integration tests. One hash map owns both the compiler-input pins and the
# narrow repository-root test exceptions admitted by the snapshot builder.
RUST_COMPILE_INPUTS = {
    "crates/broker/src/production_material_role_fixture.json": "e14757bf30ad769c728ae5c851c532f8e2161371424514271cdcbb43ae893c25",
    "crates/broker/src/sqlite/001.sql": "0d205e491294eaf7ac53a3c2c354d9cb432d79cdc2fbe6192c18760f5c6c4fa0",
    "crates/broker/src/sqlite/002.sql": "7225213820536adb56db01ae7f5f3c472bf6f6f20234e11795942385585f24c0",
    "crates/broker/src/sqlite/003.sql": "72fd0f8ea7bbe5e54462434dac4b353eb67ae7080d309c43270005955d314d21",
    "crates/linux/m16-qualified-targets.json": "468a478c53e319427619e5f313517de61d38d97f6c8f894b7acd5e07c9f12ec6",
    "crates/linux/qualified-target.json": "be223025bc8e881183bc684c1a2323f6a47bb9758feed9fc36e9bd95e2ae9de1",
    "crates/macos/qualified-target.json": "c431218ff26346463fd0482a67d4e78802a190f9a96a5a8f4bbfa5920f936039",
    "crates/supervisor/src/001.sql": "42be6a67966b98a314d7f4c1e1d3e726a8a75eb9173b23ff1f274e71f530e9fd",
    "crates/updater/tests/fixtures/tuf-expired/metadata/1.root.json": "0059f8497d16995e3642e04715eb8486a975512c3e027a22005ff02ad57e26c5",
    "crates/updater/tests/fixtures/tuf-expired/metadata/1589485578.snapshot.json": "986e82202879b96230c20e86d06bddd1e12f83496ec70f01cca94fedf142a6ed",
    "crates/updater/tests/fixtures/tuf-expired/metadata/1589485578.targets.json": "7da18c086e4e5a949aa4c9e610b045e8d1258435065d18ffb5fc61eaad55f13a",
    "crates/updater/tests/fixtures/tuf-expired/metadata/timestamp.json": "657636178d64c958a58d1bdf9a79aec21ca67dc271bc34f8d24f6e3c5438c1c1",
    "crates/updater/tests/fixtures/tuf-reference/metadata/1.root.json": "d5ffc36fbc55934878c89e00d00da4cfc6b7b46bcffec9f0de2615f238637d7c",
    "crates/updater/tests/fixtures/tuf-reference/metadata/role1.json": "6e9f43799117c28c91783787a2548a147fc63a43cdd8c5b7726a8ea9ae6ada7f",
    "crates/updater/tests/fixtures/tuf-reference/metadata/role2.json": "13036fbae07524d7599e4a346140eb118802b75912563650010bbec25c1a0ec2",
    "crates/updater/tests/fixtures/tuf-reference/metadata/root.json": "d5ffc36fbc55934878c89e00d00da4cfc6b7b46bcffec9f0de2615f238637d7c",
    "crates/updater/tests/fixtures/tuf-reference/metadata/snapshot.json": "1f72d907a95612ecbea8b6f7c7e88c2782a2e0a6e9ac6332e8ec89edb9d83a06",
    "crates/updater/tests/fixtures/tuf-reference/metadata/targets.json": "415c9c2cf31827724e2f8f72a24e41fb6327e668761dcb401dddad6e0e1db5d3",
    "crates/updater/tests/fixtures/tuf-reference/metadata/timestamp.json": "a0a055e14ce355fe655d4fd35be307e396448003d34c4a2b17e3a0c8f419e2b9",
    "crates/updater/tests/fixtures/tuf-reference/targets/file1.txt": "65b8c67f51c993d898250f40aa57a317d854900b3a04895464313e48785440da",
    "crates/updater/tests/fixtures/tuf-reference/targets/file2.txt": "452ce8308500d83ef44248d8e6062359211992fd837ea9e370e561efb1a4ca99",
    "crates/updater/tests/fixtures/tuf-reference/targets/file3.txt": "141f740f53781d1ca54b8a50af22cbf74e44c21a998fa2a8a05aaac2c002886b",
    "crates/updater/tests/fixtures/tuf-rotated/1.root.json": "738a135c9c169c25331fce64ff79839c440433edde4f57de3a93ec4017a184f8",
    "crates/updater/tests/fixtures/tuf-rotated/1.snapshot.json": "e97d5909dc6bf8173ab108986fc21ae8ff3b833f69129a2e36220c5d732b4317",
    "crates/updater/tests/fixtures/tuf-rotated/1.targets.json": "ef01a50f2d7e28b0e6278ed17657a5963a555e068e29bbb7003710608d40c1cd",
    "crates/updater/tests/fixtures/tuf-rotated/2.root.json": "8a2543538a412f98e3157b8ec69a5838ed20391586ea7c3483fe1b77b2f55e48",
    "crates/updater/tests/fixtures/tuf-rotated/timestamp.json": "9ae2908d20986b51f0d02754609437815a76cdc49790d1b898931eb57b22ea94",
    "crates/updater/tests/fixtures/tuf-sealed-update/targets/sealed-update.json": "8f770c22b9a59ea9b1dda42c6d402d0cc79d65db2bc159eb317d74212899db16",
    "packages/workspace/tests/direct-production-native-vector.json": "b2672fcbfa600e079b19e64c844248abc9a7f622792f6ee1f1303155c7bcb3d2",
    "schemas/climax/v1/contracts.schema.json": "ed3d1bc9b9b3b5379ca33a74431a9ab956713f36a848851326e2375ab1ffc90f",
    "schemas/climax/v1/linux-host-root-profile.json": "91594ffde347a4a4813be88ae5dea9fb2dfc7e289b015cba580901dd32cddd5f",
    "schemas/climax/v1/linux-production-profile.json": "c63659089ea860453307db351228c270d3503a95bb579ddfb7042a0ac859c5fa",
    "schemas/climax/v1/linux-separated-workload-profile.json": "6b5d06d2a8d358e39948126e43c927d1abf14d6d5bdc86e96efb3039fbacaf48",
    "schemas/climax/v1/linux-separated-workload-profile.x86_64.json": "ebc14c1b04d17a391d87f7adc848a180d70d657d4604e8a26cfe0c4f9c9d9d11",
    "schemas/climax/v1/linux-targets.json": "7d298c38d2314037f747bb395120553dbacd4915a5dded64f7754c2abd6c5fb8",
    "schemas/climax/v1/workload-launcher.schema.json": "daf31a610dd913cdf591aa2b3b7733195c9db3d22e53bbc8acec05b40436d1be",
    "schemas/climax/v2/contracts.schema.json": "cf988705b14223da3513259217ec5f00bb71cfe1ec21254e55d49f35b04eb522",
    "tests/conformance/climax/native-observations.json": "ade2bd721a07f9a1e21b0894ab4a04a42409cff3ec4bfc1721cdfa82da5660d4",
    "tests/conformance/climax/v1/corpus.json": "a76f5e9c7d18cfb38af5e6193f065fd9165b1679841172ccc405251f4ea39c6f",
    "tests/conformance/climax/v1/historical/vectors.json": "0b5c23ddb065707b8e52112b2267410c361b42a4d7532d58461f0b2ef659b7c9",
    "tests/conformance/climax/v2/corpus.json": "3fef1d56e119d6b95e97d9eaea1ebd3aa9901e7186d3c7c71a18e47a20760439",
    "tools/climax/production/activation.py": "58a30b869cada87d3aedb256375d07bbe9cfd8a21c16f975cfa43c55d8eb8ad3",
    "tools/climax/production/broker_history.py": "c867a9deec10b2cb90db74e0499674f2e1a364ac3edb6f6d64736ddf6f1b0b45",
    "tools/climax/production/broker_migration_activation.py": "72c4bd75d63159f24f77aa3faf556c9f1db7cd8e08ebe4b2ff54b1b8d8cc99ab",
    "tools/climax/production/broker_migration_controller.py": "4e9e73f7a4f540b95fcf7c93058b959b93ede63ed4ba7d2a85a3e0a7e78edeb3",
    "tools/climax/production/broker_migration_publication.py": "de27ac3e2e7ec935d341faa5b469e3d12706e354bb53033ab5cf1fd55511db9c",
    "tools/climax/production/compatibility-checkpoint.json": "82cae685fc16302f7ed901d18629f7d5e88a3d02dc0b57aa37b47eaf448089bb",
    "tools/climax/production/compatibility.json": "e7a67a3620f9c43031331536fa2a878b74f5f93a0b3cae6e3c288d39fe69d2e7",
    "tools/climax/production/completion_storage.py": "f29e50dff996ed12a084809bd362512ccc7dd58837187de0df4318c11aff3274",
    "tools/climax/production/controller_native_observation.py": "c9d018d16c27abdbd180efeb7c29ff01fb3d8aa330311f128c613e263fd3bb82",
    "tools/climax/production/controller_observation_assembly.py": "eb5de13d8cb7596c7b12b69eca2c461de153d63b6949cf7728779b9bf7c57c07",
    "tools/climax/production/controller_observation_descriptor.py": "8b1365555e9d1d31f951e1c8cb7f62590469001abeebd4a4665bf31bb9e6b850",
    "tools/climax/production/controller_observation_realizer.py": "73e397267f6bd832e9cfc42774243a430f82fcf050129591d7b1b04be48d18c9",
    "tools/climax/production/host.py": "8aec4c4cf15c9a4f0df6831eca69760a3874ee0bf529ac52e344239d60b4b2a8",
    "tools/climax/production/install.py": "614816647feaa27fef61e51ab257499fd3dc1ed6ba6b7c091f53e2a76772144a",
    "tools/climax/production/installer_capacity.py": "8d5eb58612719e03f8ae623b214d6aec1d2c812d3b491b246af82b3f2215cc6a",
    "tools/climax/production/installer_state_adapter.py": "b073654c4faf27791b60e4c59097223cfe9663fe0b85c5abf060fdfd99cd72bd",
    "tools/climax/production/installer_storage.py": "01ab2fd37794c32305ffd32174221d5dabe72b88d7a2ec1a1b4e831851776b14",
    "tools/climax/production/installer_storage_migration.py": "871d15f26e40a88a4fd734662cd775f2969b45c9b6b2397c61b6d5a1d6c053e7",
    "tools/climax/production/platform_contract.py": "83f79ec9d55448122ca8d97d400e9c623908402c8dcfb7b33fe619fc330d3324",
    "tools/climax/production/release_closure.py": "da1cfabbee12a5179029d5b3c10dafadf7fd2c6b7e6a072b7a9af7496213e6b8",
    "tools/climax/production/release_compatibility.py": "155045c679b56d06063dc94525b1bc1d492b94b3ef2c35ccfb6cf0ec0e14d2e5",
    "tools/climax/production/runtime-inputs.linux-aarch64-development.json": "132de3172c369cef5a0e9e1d8c141e1f7ac2f7cbf3914759f4059edc5f748ea9",
    "tools/climax/production/runtime-inputs.linux-x86_64-development.json": "58212392e608a4c365324b06a606ce645bc044a3e5d1ab6f3364af7e4d9a7b70",
    "tools/climax/production/setup.py": "bdcecb966055566178b48116b40243fcf8f3513ae9aa150c448b92ca95446665",
    "tools/climax/production/test_broker_migration_activation_root.py": "1bdd71bec515a7f4b8420222fdf7fe5ef59a2241a31db855acfc2879ee0231e3",
    "tools/climax/production/test_broker_migration_seal_root.py": "fb0cdf6a78a74dae51c558d62ee7f5470fe13c86504eea53a0426926c9d90751",
    "tools/climax/sqlite.json": "f85680dc973f9afeb6f486e1c3c6c1adcf56262029b1f06692340380e86b22d6"
}

# Complete native source/dependency inventory after the classification and
# inspection corrections. A changed or additional native source is an explicit
# requalification boundary, even when a narrower source anchor looks unchanged.
SOURCE_PINS = {
    "crates/broker/src/execution_diagnostic.rs": "284ee8e35c76c32fa48916491ccf2ed4de80a0e5f3333729ffc393e1d6e90c9e",
    "crates/helper/src/admin/retention.rs": "3de3efd6757418188111f31acc27ff80619720eb11620e4acd34c69b3967ce27",
    **RUST_COMPILE_INPUTS,
    # Imported by crates/macos/tests/bridge.rs through #[path], outside crates/.
    "tools/climax/m11/opaque_bridge.rs": "376a74099c6e47f1b3189a1881c969a5d2adb5a96ef6e5fa17ee3c3388c96646",
    "Cargo.lock": "0678c5dc91da6d1c1502d1bb21cb6e5669c52868b0b5c3ccb0248d94159171f0",
    "Cargo.toml": "3f1038dd97d84d17c135763565208155c07651695320d5a7a261554ab1f3da09",
    "crates/broker/Cargo.toml": "262872fd358d4572f076df8ea51f55ea13e6f693a8e34b730457e23b05dae2f8",
    "crates/broker/src/admin.rs": "d1ae033ae0554cbb42d292db30ec17c8eb835a895ad8e1b40b453828b567ccce",
    "crates/broker/src/admin_client.rs": "6f2c4232fe1a45fa3aaa5faee9d9af30a62fd9523dfde8683416fd928103f431",
    "crates/broker/src/admin_transport.rs": "c80b87a4082146e257f6f5c89a5f4351068f1912c314c7dbf3d1f4d656036457",
    "crates/broker/src/bin/climax-broker-ipc.rs": "ed4d59c3c0c70a23b4d84250709ff35dd5503f6bf0ae94ade89557415d1924cc",
    "crates/broker/src/bin/climax-broker-service.rs": "cbc723d81fa63cba19d40fe066c5d972c2dfc735e6941bd7515c7eb9730f360c",
    "crates/broker/src/bin/climax-migrate-sqlite.rs": "7f3fa738e1c8f5e1c82a80d005639ac3d09e419e2ea9425cb3fda5addacb71f3",
    "crates/broker/src/broker.rs": "354890cc51e53f163ba7970f8a3edb847c51bd8e20901386ee4f3c9a3ed381e4",
    "crates/broker/src/capability_projection.rs": "a3b5e6c760cd168fb94ab8fb0182c794c0651919369bc6ebf2b76378decac5c0",
    "crates/broker/src/control_read.rs": "375a4a2ac8e3cce851ed73fed5fbec99d4e3f13ba69886d5b93e784c88412451",
    "crates/broker/src/coordinated.rs": "ba5a7b21aacd50f8e83a3ce06b541c1ec8d04413e6d9f0a21525634a5aa7b60f",
    "crates/broker/src/decisions.rs": "adbdcc42f3ebe1fb138dd2df40bfa58bb07f37e9c6f2cc60ee0ece10f7334ed9",
    "crates/broker/src/directory.rs": "fa95011eccccc128608de31da6eb8614e615da842fdd151bbd93f1a284871b7d",
    "crates/broker/src/external_identity.rs": "f9cc1bb541056ce02d5149a66ea4db26fe16d93cfec01fe2ce658dab72604ee1",
    "crates/broker/src/fake.rs": "f4ddce4862c8aa1c12e563886c765808291865ee17cc50b14c993d35be3c4f06",
    "crates/broker/src/host_admin.rs": "ce9c960f4f1363e02b50afdfbac7cb10d5dd3af6f6d6c48ff388b7dee5d27963",
    "crates/broker/src/idle_exchange.rs": "02474199dcb5bde8a394d6f4c10d531079b12c19a235d2f4348ff21bf0baaeb0",
    "crates/broker/src/inspection.rs": "d6c69cbd3d7b03e727c429d223b77ed8102a1daf8e9a015d3b9822f46d379e79",
    "crates/broker/src/lib.rs": "4902497d63bdb1bf730365a22157e1e46fb0634d9640971d4d794ad002b8fed8",
    "crates/broker/src/local.rs": "39432aee69e9ee417d245409b8ca329bb5e77ee30d473fce26d846932e31ee90",
    "crates/broker/src/local_recovery_tests.rs": "a432e956d5ba5facabd1382082a0318ffdfaba86b0bc773586af205d3a99eced",
    "crates/broker/src/migration.rs": "b06e6056221c9df8bb70e25f8b31df16ed71c7b36d41ef786879226219caa2dc",
    "crates/broker/src/migration/core.rs": "ef6abe589f246b9097401d0249790d2f8662d864f4507ac3edf1db76cc065b4a",
    "crates/broker/src/migration/correction.rs": "22cf8655294175cfb087631a735c4876a36f746411b4cd43c6cc6fe1fa3fa8d1",
    "crates/broker/src/migration/export.rs": "466c657dd2afa368ae16fd0883850989e2091ffb9f5e42ebcf75d71116d343ad",
    "crates/broker/src/migration/import.rs": "cf2e12872621c6cfda88841b4e6739de9365443f1faeea47ed757aa0d251360c",
    "crates/broker/src/migration/legacy.rs": "7336416e341c95d254b9389914250b8915a4d3368bbb7066794779c28e2f739e",
    "crates/broker/src/migration/manifest.rs": "8b5cbce8eec1b3190c880613999f12effb426c40570670a9746a6ebe984d82df",
    "crates/broker/src/migration/mapping.rs": "7887564dfa749fc8f15bf56709d136c376ad9daf40f13b77322d1f48c6b78da8",
    "crates/broker/src/migration/tests.rs": "4818393d4ccee39485c05204a9386822073f518d1bc58c0893e40dce6fc87891",
    "crates/broker/src/native_inspection.rs": "f2cbfb853cb0fd1e549270d126e792fc855e4441b073bc71b08b42baebb937a6",
    "crates/broker/src/native_only_tests.rs": "94bd691e98aa763adaee2a10da43a966c54dc7e600813e24f70baecdc8544d6f",
    "crates/broker/src/offline.rs": "3358312d24312992826ce937d8d2a23ea07e4548bccc32f54f1aebf4d9e1f157",
    "crates/broker/src/online.rs": "56029c2c19718f6bf6f17b2ed75fbc8ebcea7ad4df1644193ded9d6b44af9fc5",
    "crates/broker/src/output_collection.rs": "93540ff450da7b62e4e8de42932fd7d568cf3d03384b1e0dab2f2dd2ad3c7386",
    "crates/broker/src/physical_client.rs": "6cc1c95fa581f41165170d4234376424d2027c13f3dcb310c1eec5463f45fb5b",
    "crates/broker/src/pi.rs": "e8ae19ad8118b670933d094ed137b150bb98ffe6fbe4cbed52b104fbd2a92c2f",
    "crates/broker/src/plan.rs": "3b9ca86c5363aaccdc67eae8a3f5c5d4138f4c8ad43c94621a0c6bc1dac80cc0",
    "crates/broker/src/production.rs": "92536586d7dd3878ecb93fb766f1120f141ecd6f8c45ac7d6fe7e7da6c3486ef",
    "crates/broker/src/production_capacity.rs": "c5ad464f8dc5fb9a95c09f0c882d5484a3c5dea0c717fdaa49eb04b737bcdbc8",
    "crates/broker/src/production_capacity_tests.rs": "ff30847e3fc24e0aff9b5de85353444f4becf9052768cc5cf69e7a336bf58ced",
    "crates/broker/src/production_generation.rs": "29e03db058c090e440990bd4d76fe4c274cdfefef50d8e66056c0d063af7dbd2",
    "crates/broker/src/production_material_role_tests.rs": "321c3bc67a0fae5e95878533169e95c9bcd7a63a519e27bfb12dbf4a1b89e176",
    "crates/broker/src/production_model1.rs": "9a895a91a24d8dcd50a40c03862e65223e19ae42b039c6c2769407e049ffcefc",
    "crates/broker/src/production_model1_idle_tests.rs": "caec77417d737aaa7a9105b9f6d38869cba004416401f6b37968fa8e0511440b",
    "crates/broker/src/production_model1_v2.rs": "3b9e7e6cc5f7ad30b0c28f4f2d6328e312e8db3af37c903b7445030a2b74bfab",
    "crates/broker/src/production_model1_v2_tests.rs": "ef7ca3da49a70e352662da26359bcc7201e1bcaf5b5771c89754f5db585dbe23",
    "crates/broker/src/production_readiness.rs": "bb2993c30444c3dbd15b6d5aa2a0f4331b8197bf37683e02f03efd22f19f15f4",
    "crates/broker/src/production_readiness_diagnostic.rs": "3a0fb9a4bf125d0e973cf5cb6598134fbdc2b23f3971fb9508dcbb7b250a6568",
    "crates/broker/src/production_readiness_tests.rs": "b2d1762ad499e946991ba45506551e1a0671e663c55d95a6f5983bbaf685ea20",
    "crates/broker/src/production_retention.rs": "9adc1830ea09e92a4e399e9b5a3a2b53f11fde0e290a71495af8796100411011",
    "crates/broker/src/production_tests.rs": "63776fa289312893b508583765a3f1c6ca5e0cec33a26ad85a3f53fe3d1e5af9",
    "crates/broker/src/retained_sessions.rs": "8fd4809f8beae8ee86f36a4f0e5d279450e23964c71c44e64ccac51ff2e912e1",
    "crates/broker/src/retained_sessions_guard_tests.rs": "1103e7d4deaabf8b268c6f79c4d3b606d9ea656987e48dfea71cf89230f95d1a",
    "crates/broker/src/retry_collection.rs": "de0281da7d2a76c81e937249276ed4334718d0fa7f2ac120d2cb27d35fae30d9",
    "crates/broker/src/retry_collection_tests.rs": "87c513bd9adeb63665921db0b4394c27034e940ee616a2eb7a274eaaa5fe4852",
    "crates/broker/src/retry_owner.rs": "b7fdb3a47af1610c0cf6b9f33678a6f8764742fb29fc83144c6249895bf8e96a",
    "crates/broker/src/sqlite/archive_access.rs": "db39ecc93e19f3ee8ccb4037049bb432d34c720970570ff26c91d19722af26f4",
    "crates/broker/src/sqlite/archive_prepare.rs": "ec2477879ea09022025e5b32ebe7d78c11bf20efb4be2ccf5f16a8eea0ea4ea3",
    "crates/broker/src/sqlite/capacity_legacy_modes_fixture.rs": "2b41e90c5739cd9305354e66245eb0934b72b402b0c224f2a2fc4d8a0ce08b67",
    "crates/broker/src/sqlite/capacity_mixed_fixture.rs": "05aaf8172f309c30e43721be392671eb4354c8cf4ac5f1b0b3a1ebd2bcbbb866",
    "crates/broker/src/sqlite/capacity_runtime_tests.rs": "46d2763be6cd4284dc33c24476e370c0b9b614cd33eb6fa086ed81705eaa61d9",
    "crates/broker/src/sqlite/checkpoint.rs": "6d6383cb1a4e42cf3b09392f2d96c0bf8bd2b7647ce0c3799ffe29108916f40d",
    "crates/broker/src/sqlite/checkpoint_capacity.rs": "b8e6db280dce292d6a8b92c4c73fa3160b65120a5af838289db8ceff3d81897d",
    "crates/broker/src/sqlite/checkpoint_tests.rs": "ad6a36dae1c9c2d8678d6627ea5b718fa9b6608cd72152e3b2827d524ac65fbd",
    "crates/broker/src/sqlite/control.rs": "d2bd1937a49c0f01d445167886a3515d94ca2266da2ae533bd43678d7f3e993f",
    "crates/broker/src/sqlite/codec.rs": "6e1cd3d72119b3a233062540e0cd1731fc8ae10a1706d8d4a477e540cf06000e",
    "crates/broker/src/sqlite/completion_bounds_tests.rs": "93983e7dcb4f11147c04c51497e4ea54c7c2cefb6384752d16e38489d9656598",
    "crates/broker/src/sqlite/genesis.rs": "9cccb5be856dad4760008aa100c22852d2b7fa636d5cb270bf13710ae2f316d0",
    "crates/broker/src/sqlite/history_archive.rs": "49f7439293b54a850c0bfdba1b2fa8e35e79184ee891fdbb2fd7053132ae788f",
    "crates/broker/src/sqlite/legacy_inspection.rs": "bb8415af5be44f823dd67825f07c5ca3db862dbdbf0df6f9b91299be693d6600",
    "crates/broker/src/sqlite/legacy_maintenance.rs": "6c78fe6c3597a69b4f4330185b0ad051d6c3ff2da7e4516ffddbaaf28f2bf5e5",
    "crates/broker/src/sqlite/migration_binding.rs": "8005b42683e16968ddc681b7126d39ce725a31cd3f4c96a1751dab494e65c7ee",
    "crates/broker/src/sqlite/migration_capacity.rs": "8177087b4a48ffd8f807a38130400df368ca37f7766b1d5dc7a407e7631baae3",
    "crates/broker/src/sqlite/migration_completion_tests.rs": "af7f5e94d3ab0845a7f6a59627d9ffbdddde5d3a55491830edd6d5461c67c954",
    "crates/broker/src/sqlite/migration_controller_observation.rs": "bb882f81efc616f54de6dd1c0cda3188becd254629ad9bcc4e7f5e98f022e8d0",
    "crates/broker/src/sqlite/migration_import.rs": "a0eab3c6b5bf6f96d4ffa1781397177b54eb5ab6a2e375f341ad51457ec148f0",
    "crates/broker/src/sqlite/migration_import_tests.rs": "f275ea1f98f443126753f3b153988757165df50882dd7336cd67a527dd2ecebb",
    "crates/broker/src/sqlite/migration_inspection.rs": "02d2a2fa5a26e8dc1598ffa57252259a069b8d41b8e909b4ee9c3a68434b6d68",
    "crates/broker/src/sqlite/migration_io_fault.rs": "1b154edf3d0012702cfc0b24292e2fd806b64361936fa6e859199524be00454e",
    "crates/broker/src/sqlite/migration_paths.rs": "f54383663b08de4d781d3a5e34bbe2d00eb7653fa4b2a8a855ecf06f06514e59",
    "crates/broker/src/sqlite/migration_selection.rs": "05b83c8f02c0ee91948a437c2283d2272c87edf090314f8dba0a3fbe88cf73fc",
    "crates/broker/src/sqlite/migration_startup_observation.rs": "b018306c29b0b16e41038d901298e6c53b807db5509f3ceb1f8fe9b16ead224f",
    "crates/broker/src/sqlite/mod.rs": "d485963dfe0ac1b378c0b54273d3b144f797c398f4663b00475791129712464b",
    "crates/broker/src/sqlite/observations.rs": "a1d5c5b2713b3258e7cc26fcb19b87fd53c814f120fe1f8fe5c93313545ea89b",
    "crates/broker/src/sqlite/offline_lease.rs": "3d5c516f6afb225765148cb32072e948780aafbd192415f26a6b1f50acad6823",
    "crates/broker/src/sqlite/replay_tests.rs": "7f661bd87085a607f7e13696d7b3017bb77d3da3e16bdfe2bdab4214b3825dca",
    "crates/broker/src/sqlite/tests.rs": "8f94916a21414fb5555e0bae4a1a997e3fdaf08af397d0abf89f7758563e447f",
    "crates/broker/src/sqlite/time_observation.rs": "f2b5699ad5dff3e9023c2975922c0e47ed60fc9b8c879091cb20463d9a8689b7",
    "crates/broker/src/store.rs": "3ee5638d2908e46f069d6b673fb2bea6dc5a21f06b1301cd76b534476539734c",
    "crates/broker/src/synthetic_ipc.rs": "a80c231550df1f0d1842f7384c2a139ecc635808f524d6dd30476c8bb2fe9ab0",
    "crates/broker/tests/conformance.rs": "fba1375aa05f0f73505810da6fb7f840a470c05eedcd394dd78ef4756f8ea32a",
    "crates/broker/tests/coordinated.rs": "44fc6d71497b3757d95f070abda9bb2850b791b51ae3311b76fe41eff96927c1",
    "crates/broker/tests/domain.rs": "d7ad72cc1745777ea43e1d5cb6e1a407e6fa20bb93577469c53b0cbe202b860b",
    "crates/broker/tests/historical.rs": "4bd7fda3c9fb02932d48670e9292161e3aab52cf4c82ae7b4524ad4afa10f2e5",
    "crates/broker/tests/sqlite_domain.rs": "bd05dfbc215c8a6caabce9fea2d410dec4b1a5002cd8854baeed4ae87f1aa55d",
    "crates/broker/tests/support/mirror.rs": "83d1c2c77e42aaa14bf383dfcf64fbef6f4e03274ae84bd7c54a94a77dfa1117",
    "crates/broker/tests/support/mod.rs": "890d72c3e9edf2c1e0489d2d56a75ea33d8e5ccab195cf204ac7371e207988d0",
    "crates/broker/tests/support/scenarios.rs": "b372d10751d30980b066439aeb61f3f14f6d94f1ea402cf8cee6682a8f913145",
    "crates/contracts/Cargo.toml": "0b5a801344525c857c16969b7dfbe80123fc95bb037b0cbb082d16e4b83f8d62",
    "crates/contracts/src/authorization.rs": "3bf39b5623ba50865919bd520917a2e80bb4ba1580ec98ebd7b1e8c98f8ed168",
    "crates/contracts/src/canonical.rs": "2a4ecb990930a404c4938d02161a51d8698f09280849dc1757dbb8ee71ccfd4b",
    "crates/contracts/src/lib.rs": "7448964fe17f0b544ec544f3a1569fb7712cc3c200a409ae009360c40172f4c3",
    "crates/contracts/src/migration.rs": "2356b4c51e9255530492360d463431d2dcf2603ea84c7bf3ba685b211cba45cf",
    "crates/contracts/src/native.rs": "3776083f031b44b8e1a65528705da65c5f3f371d329d815909c2f7e9d6cf6188",
    "crates/contracts/src/schema.rs": "017353a639bd53cea6678f13cf3721ff29f2b288ec64f50d3f36c2f4111e68c6",
    "crates/contracts/src/validity.rs": "b09a9fad00a048c31ec3b3b201fa36dcf5a1317e4c8f861dc2cd38337eba8631",
    "crates/contracts/src/wire.rs": "dd4f1cde05ed50c034ad2b07c5d9e1bcf03786e67354441be1239e5124a13e6f",
    "crates/contracts/tests/canonical.rs": "20d496e889c4311c09801ea577bae71453afd3b92e12f767a16b8357b19e117c",
    "crates/contracts/tests/native.rs": "ac79f267849f738ded46f42e3b973b184a763739be971afe41ec296d8f9f2727",
    "crates/contracts/tests/support/mod.rs": "f3facfa41877f7e931be3ddee2836cdbd64b6dd542d062ce6b6a4bc4ee9b3d51",
    "crates/coordinator/Cargo.toml": "ea9c733d8df99bed10297eac1fd9a66481bb5c9053c1118f4a58527c780530d1",
    "crates/coordinator/src/bin/authority_bootstrap/mod.rs": "3744abf13c297a2e596d8b6469ead7f4be77ea9127837e2c4304d6fdd664ff98",
    "crates/coordinator/src/bin/authority_bootstrap/tests.rs": "240d47359cacd69ffd5d6496a4d1aeb29620e9b1444e262fbbeaaac19d384d02",
    "crates/coordinator/src/bin/authority_model1/custody.rs": "74c5f04f55f9cb6b00e9b514d7b8faba6e2443f452e7f9dd174b83b08acef47b",
    "crates/coordinator/src/bin/authority_model1/diagnostic.rs": "e997f358b22902eede09340efe0f9e2411f8cf28128905b92886a8f4de78079f",
    "crates/coordinator/src/bin/authority_model1/dispatch.rs": "8de098b0772a3bbde011c3556e4d9a3b4c8e784213a3407f4bb5d9ac69253386",
    "crates/coordinator/src/bin/authority_model1/endpoint.rs": "da33a4e1f1bf9f89b9dda20e2001c177e261789e1eaa98cc4d6828bd78f6f4b8",
    "crates/coordinator/src/bin/authority_model1/mod.rs": "7d3dd3ba098a4a7cb7f5fa14ccba87a61d0b18c0b731b95ed90d03d4250327a7",
    "crates/coordinator/src/bin/authority_model1/session.rs": "4078724260f0f0e102477facdedf6d1c11e1ba610920ba3ee894eaeec28d065b",
    "crates/coordinator/src/bin/authority_model1/tests.rs": "dd2e36c29abc963507dd226a25f1a9521bae45793326ff061ede1dc15c290c75",
    "crates/coordinator/src/bin/authority_owner/mod.rs": "ec491dd842e08e2ceeb56136894edb0c94c6f4d557f307b4e6eb1e8769aa05ac",
    "crates/coordinator/src/bin/authority_owner/realtime.rs": "e7cd51cd60a2bd5631ccb25d5c89ae837a69e1bd1246433f2020ef9b2233c03b",
    "crates/coordinator/src/bin/authority_owner/transport.rs": "f624033f421fe10d430856f31820d4c36994ab48b4ce109d80f99f5876dd5051",
    "crates/coordinator/src/bin/authority_shutdown/mod.rs": "c50d1ecf1395534f26541111be54b24556762569e12e7b70fde24685c25b971f",
    "crates/coordinator/src/bin/climax-admin.rs": "ef02303973c1f00d37ae1797dd87356028575419a25529d57617fffa690f7e30",
    "crates/coordinator/src/bin/climax-authority.rs": "677d51de9d5e228531a29c1ecc3503710473a68d148b85c9f1535b37f2c4e25d",
    "crates/coordinator/src/bin/climax-coordinator.rs": "522680b192b47ce505f586c5e3a67644db154308049fa76cdf64ea7bb55e68a5",
    "crates/coordinator/src/control/active_access_projection_tests.rs": "4b9be2dbc9c8b189be20ff98c30af327a2b4d8b89e9872e719bcec035c779779",
    "crates/coordinator/src/control/auth.rs": "6ab64161aabd3c8f5edf7473d6e29c198c760554d6438ffe0360c41fbd24c5ce",
    "crates/coordinator/src/control/configuration.rs": "76e08008f644aaa3e6158db5819a7298437cfbeb7187e6f7e59ba0a94cd2edaf",
    "crates/coordinator/src/control/configuration_observation.rs": "5432b76aa873aab464acddd548c2a60c5eac2eab3838b79294421ed66ac009c6",
    "crates/coordinator/src/control/configuration_tests.rs": "eee5fe65de8ecd7b391ae7ee5a3d5ab74533edec3075aaf89ba07f5118959e04",
    "crates/coordinator/src/control/configuration_v2.rs": "08435adda2ebd5df398ec85ddf09623ff2442710f79295dad24c2c419b9414dc",
    "crates/coordinator/src/control/configuration_v2_tests.rs": "e243338f3cfc999d0d473f21e64af34ad80f5ac211b0ca66a1805285707951b9",
    "crates/coordinator/src/control/continuity.rs": "f3f7b8754eefb22948a7b90a6d3179efbded78a5d1e1c432834ac2857564bb11",
    "crates/coordinator/src/control/continuity_authority_negative_tests.rs": "b9e2497c54ab8f3d9b00b816139210694b8c58ec771f5621a757d418400a227b",
    "crates/coordinator/src/control/continuity_index.rs": "93f9da3ea20901915c9602e06a31e5ce000a844dffbd7cb5e0bf65dbf5991218",
    "crates/coordinator/src/control/groups.rs": "6af822945164fd55d23f88ec052aa410ee7720fbdd9b002d1b1b1ccae3c1d0fc",
    "crates/coordinator/src/control/groups_tests.rs": "782bd426dc22f6044cb4f8b78dc7324d4945b55a7de84160e52efe5f4a3c6ccb",
    "crates/coordinator/src/control/idle_growth_tests.rs": "d91cdb7eb5b6c57ab98a2967525af33ab33752cd72570a0ad72461ecfdf6e265",
    "crates/coordinator/src/control/indexed_continuity_tests.rs": "f558606a1d9e42005385ba999e5de06fcc8e0815e7d0b38662b39acf88f2f937",
    "crates/coordinator/src/control/indexed_measurement_tests.rs": "661b5b8290c07cdf7858313fd6a6df6405ebc888433f2a040573c8f8850d62d2",
    "crates/coordinator/src/control/indexed_qualification_tests.rs": "64ed80b50f8fa5f6f421d64c9e8dc3e720c589545a7640790a3be31170877c14",
    "crates/coordinator/src/control/installed_profile.rs": "51ba86edbc8408a1a4371fe23409c6e99fb9acb84c27dee1de9cd6bb055fbd7c",
    "crates/coordinator/src/control/local_inspect_scope_tests.rs": "ff1d20c0b1dd4cac6b320c0e6b382d2a3738b6a3df035dbdd704efbf6b542a3c",
    "crates/coordinator/src/control/local_session.rs": "ced53afed8b41ab424e0f49d5a1062a93a5163f6c4724c42279b1d7020f8cf8f",
    "crates/coordinator/src/control/local_session_tests.rs": "802239f12445039cd05a62d66b1dcd98cbdb96a1652ab66389b01db4602cbad8",
    "crates/coordinator/src/control/management.rs": "4fdb25649c6e3e76249dfee0a3fa15f785e429e9d46ace09eca402e5afc2047a",
    "crates/coordinator/src/control/mod.rs": "03c4c1e8b5efa4be15ecd467960d47613a58d04ba1017625c21050693ccc700a",
    "crates/coordinator/src/control/model.rs": "2760b97a1aa962e4dfc41e54d019eabea00fe3be232f1852185b9bf587d75375",
    "crates/coordinator/src/control/offline.rs": "217fbbcd52de732bdc3701dd361c5acd42daccc29068e9e8f580e54618703d6d",
    "crates/coordinator/src/control/offline_tests.rs": "e69582892e002c1ed3ced5d06fc51bcef4099b763d0fb6e08faaa83e73443aa9",
    "crates/coordinator/src/control/online.rs": "9f82121bd4aee69895227b9d8aeb8d9ceeaff4c733e255964a44df51cff76600",
    "crates/coordinator/src/control/online_idle_tests.rs": "d39e72ecbe3ec8b3eff3223a9f5c6fcbfcbd285543c8b840623d693f57727ab1",
    "crates/coordinator/src/control/online_tests.rs": "158c4734d14d05360968611ae4b296c6bac13e870c70b26b1c659fa3ba8b3e64",
    "crates/coordinator/src/control/prepared_setup_tests.rs": "d9d302eb1acdff1a50bd05a754db60262e958a3e02eecfb1921818d50c7dc7c2",
    "crates/coordinator/src/control/profile_authorization_tests.rs": "8cc97dbba7919b7311be426d36e08cc3249f0ea582d0898bae17937747a8ab20",
    "crates/coordinator/src/control/provider_handoff_tests.rs": "f2e3dba402e37fb45c67c797ee76e888b899260388ad61c04823acfb93bcd0f0",
    "crates/coordinator/src/control/prospective_coexistence_tests.rs": "0bc630b96daea4bfd5a68067ecb75e650bb131e36f4e6358bab0692cbd41c1d3",
    "crates/coordinator/src/control/providers.rs": "5aa127ddd6f5548acdd0caea401c4ee4a37ebaef35cb4a4a1f313b525301f8bf",
    "crates/coordinator/src/control/public_views.rs": "0c3a2751f1284abb5c3bdf334342eb46c18d207d37d43a18047c70d33d68b756",
    "crates/coordinator/src/control/public_views_tests.rs": "2c90bf47587d5885cfb568ab66e09ad7d1cb5af4664c71cf1a56b8874488dbce",
    "crates/coordinator/src/control/real_adapter_migration_tests.rs": "1a04e069198ae4a96173510e8ada426212ec2ef243ee0eee7df0494e68909479",
    "crates/coordinator/src/control/resolve_custody_budget_tests.rs": "c09bd8871ac50cb766a00c9551bf5550d9ce00ba79987eaa808a96b91cae54b8",
    "crates/coordinator/src/control/resolve_diagnostic.rs": "31f5cd59c982cfea2e49b89780f2688c5dfde13159656c0e8d21a49291cf2e83",
    "crates/coordinator/src/control/resolve_diagnostic_tests.rs": "cc8756c995ca2af54cd9907620a8edf32a413b640f311edba4465c5410a5b49a",
    "crates/coordinator/src/control/service.rs": "c3a2421ccd113914d7a26e2a2ff34fd4c098ca63b49a5572dd2f8912f6de1b58",
    "crates/coordinator/src/control/service_tests.rs": "601022741891b263f0f720c602de20442120becea26f180bdd8288659c1cfeaf",
    "crates/coordinator/src/control/tailscale.rs": "53a363f426f180b57acf7eb10cb41a217a389f2300126f0a955fed6917e5caf4",
    "crates/coordinator/src/control/tailscale_tests.rs": "37ace4bc1d1b099aad5727632a540bcbf0b96020b9608f337331d4b8d612cd79",
    "crates/coordinator/src/control/tests.rs": "e10d06cc08cdecdcfea1484d1f11a1c612a2d46e3b8eba39ce52e5a4304e1682",
    "crates/coordinator/src/lib.rs": "9cbb671f825deef627b0cebbe8305747627be484834024315bb746123be84940",
    "crates/coordinator/src/store.rs": "009eebf9b5804f31674d6bebca0d6e397cb4be8a9b3930a571e967a337f690b5",
    "crates/coordinator/src/store/control.rs": "60bd20f7174939d9f1c1ee7a1766378187bf14318104e83e24ed8cfbb453d856",
    "crates/coordinator/src/store/control_genesis.rs": "2eb48d62d1b83169f3660b2cd473cd9a8bca8437e3fa36d1bc0600473efa3a18",
    "crates/coordinator/src/worker.rs": "800e64faa41cd5b88331aba126a7f7f7c440b31fcef66b3173a9649039f69f70",
    "crates/coordinator/tests/coordinator.rs": "36fbc01431ffddc8bf6dccaeb108d074f7dd2c9d779a3774729f7e98b0f86966",
    "crates/coordinator/tests/released_management.rs": "e07007cada00fb5eee28bd6389a21ffb6cfb6777bf3298411d3bf3c467973a2c",
    "crates/helper/Cargo.toml": "c232f5eb06e824639185941b4e88db2c75c99a26a62510453801f1e66d35131d",
    "crates/helper/src/admin.rs": "e4eeff3ac68b4f8ad0489dbdbb33b0e85c2e7e93f561a81511b8c1d19ff19be0",
    "crates/helper/src/admin/capacity.rs": "ef199a5f162a652daf93ade7bd1211463a8864b539590f187bebc00b0a5f8d90",
    "crates/helper/src/admin/capacity_runtime_tests.rs": "85037e4b65fb6f0e89979b3b670a979eb356f335351b89a53cfc0eff3d58a248",
    "crates/helper/src/admin/checkpoint.rs": "a227d0a836076282e0e2aad317866cd4da83cea7a2f33dea4abdacdc0cfb35bd",
    "crates/helper/src/admin/completion_inspection.rs": "98388ed201a6d90ed941ab68b7f8ea103ac6c40caeb8a62f7d4c64e926b38ec4",
    "crates/helper/src/admin/installation.rs": "d52597cab35a156dd34bc7a176bbcd9d6674e1a07308f5c29f942d3ecee18710",
    "crates/helper/src/admin/installation_tests.rs": "c3094e497907400f909c410308eb4eb9b40aa030e7da93730244e6392c3acb09",
    "crates/helper/src/admin/launcher.rs": "76c7e0ab0157f18dfdf4cf77ffdac8b6c92894c67fd9f45ce85dcc0dc3c31ab6",
    "crates/helper/src/admin/policy_update.rs": "43a2050ecfbca094516a39a4bfdcc685467bff69bf539bfd78a7c076f945b9d0",
    "crates/helper/src/admin/policy_update_tests.rs": "e0072e7dd3acaa39f7933083967ebdf3c3b43d8aaf304a1032e3159e9e91ff1e",
    "crates/helper/src/admin/prestart.rs": "381e17d0070e33d3a827fed00d41a151281359a1e3939a4146bd6f2850216abe",
    "crates/helper/src/admin/prestart_tests.rs": "dc2b33210693a9c2d7faa82ad4dddc4c9324761dda8c6ef5a19b50e2f1f9908d",
    "crates/helper/src/admin/reservation.rs": "2014820e50f7f6b462b877f0d8e8fffa9b58c51432182c6dc5f4fdd8a234907e",
    "crates/helper/src/admin/reservation_tests.rs": "bc467e6fc069a22bbded7bd7de8f367ed5697b628889ffbc11858749cb18d8cf",
    "crates/helper/src/admin/store.rs": "6d5f9adb3d83441847bd972196931c0aca0bf8e54f261e601d223f516da2f499",
    "crates/helper/src/admin/tests.rs": "5337530f4135c3ebd3d101bf5c10ce9defce07ccc1c053e16aead8f205384662",
    "crates/helper/src/bin/climax-admin-launcher.rs": "e0d7271120bac9b6b8c581564805974f8d363d0572db0c4f8a03d861849004d2",
    "crates/helper/src/bin/climax-workload-launcher.rs": "cf4eb5a817fe97111580314ddfa0249cd5b636622f502766a30f41c9c257f003",
    "crates/helper/src/capacity.rs": "03f08d245a49620d98c5bdb4651d85950691bab6bd5480de839e730b3258aa69",
    "crates/helper/src/capacity_diagnostic.rs": "6eb39f8bbed6be35a867f378a7aab1cb3a4e9fd4758b9ad6c385bf829da5edf7",
    "crates/helper/src/capacity_migration.rs": "c5176c8a98b664bf602e9bac57f81ffb558da639c6eb2c0e0aca1d4d7179ade0",
    "crates/helper/src/capacity_requalification.rs": "6f5e6c81cbae464fe0bec46fc656a37f6a592f2b19b8c95e4759cf1d84e795ca",
    "crates/helper/src/capacity_transport.rs": "b71330d9f99c018857ee83efc28ad5d80a4bfc200515b32d39ad89e1e3e0e365",
    "crates/helper/src/capacity_transport_tests.rs": "7a4bab8bb175507e805b622b5cc98f9c2f9113d528d25894a8b83a03b59fc29a",
    "crates/helper/src/execution_store.rs": "577d7438e342f0218582bc9fd64ee9aff8fc8b864f657e3b0696a46b0ecd358e",
    "crates/helper/src/lib.rs": "d4ea37f1bd51cabdf8165e1c872efe216ffb30892a71408be59ba1c92e2da0c7",
    "crates/helper/src/protected.rs": "99dcf441c72a8727ede867e2778fa86ec74101bb4b749fc4df810569f6899550",
    "crates/helper/src/store.rs": "4673f47a740a36f512ef2f605833499eb6a1293a8b4d6224495115f266d99b33",
    "crates/helper/src/verify.rs": "f6632d58b3377eff08d847a84a16366bcb3a91e4b65ab84e92d00ace62d3227c",
    "crates/helper/src/workload.rs": "30a0c1ac6c2f8856cab052c2d4ff777f09ffeb90f61e223da353845bcb8ce3f4",
    "crates/helper/src/workload/launcher.rs": "58ce53bf4779e129909d5840860fb91c8f5f967ded2f8cf4d210184b4a1efb3f",
    "crates/helper/src/workload/task_group.rs": "40d7810f891e520b6274b47228a298a5f048eefa72d662421506eb9b93e24d9e",
    "crates/helper/tests/qualification.rs": "f9df93149277f6b5dc9cc655506728b5d6e597738e1290582380393ee90e7ced",
    "crates/helper/tests/workload.rs": "7fb61ee5cf64036c2b1bf8b0a9676346f7af1c9b01f8512bad90c33c9661e9c3",
    "crates/host-channel/Cargo.toml": "220cbbbaef898f22dfbd0a76a1a2d4f83d79315f4ff54d8f08d739cc65d24555",
    "crates/host-channel/src/continuity.rs": "7f6518dc7e2f530bc36b2376f0b921df1228cd6f5991cf51b1e272194d028966",
    "crates/host-channel/src/idle.rs": "1d9147a26f5847d4cf9b2402b0a69971cc79c84ae327fa2aa28591d0e35aaba2",
    "crates/host-channel/src/lib.rs": "714b7a65ea403156c582435f301c90b4c64f48f209d11f09f7c10e351f855801",
    "crates/host-channel/src/offline.rs": "278c2ac8d14dd242c97a87f43f42389753c54afb79e406e903a488d82982d714",
    "crates/host-channel/src/online.rs": "83e8419ab6f87ca524767fdd7c0dd1d34ffe039c90c299ac195754ea3458ccec",
    "crates/host-channel/src/retry_owner.rs": "248458656bcfddd15aa2b275e1c19a0a3455dc0c0205470e6df499424ae7c5fa",
    "crates/host-channel/src/snapshot.rs": "93c3bf380e3c1869ac1e7a6ae9ee491d3981daa9b8e078c75ce650d487456ee8",
    "crates/host-channel/src/transport.rs": "2a1d73ca424018716928dcef941aaa04e20c8c81893244651b0723ec3b3f02e6",
    "crates/host-channel/tests/channel.rs": "76377b5b800e08dfd56a619ec1ff4e0776924a14ab61db23b12aed0a6ee25a05",
    "crates/host-channel/tests/native_contracts.rs": "dca0fc92d5a881a08000ad8817b6ab6497673d3084e17388f2cf38d2b7d402d3",
    "crates/host-channel/tests/production_direct_fixture.rs": "0d09193eeb1cc62d0e1d5f15ac4231926ab188ff4af27c3b6d8e30dd69e8cc8b",
    "crates/host-channel/tests/support/continuity_transport.rs": "e59ac9ab4c32480eda04e9ab0cd6a5370bec86d217f21f50f0c40a39f594a79d",
    "crates/host-channel/tests/support/idle_transport.rs": "2f2954b709022faba25640b3e3f9e63ba9d334c687231f382318b8b155dde83d",
    "crates/host-channel/tests/support/idle_wire.rs": "22fd568aebcf491e02cec852cde6565859330807189b60e0318dd32639aca43d",
    "crates/host-channel/tests/support/mod.rs": "aeead54e44fa74205d4ec6d79aafada745967f702b7c15c5b442f15b474d38ee",
    "crates/ipc/Cargo.toml": "494b8517bd20f46e65f5be7a80e4339a2bb0ce49d9c8362abb9688653d0181fd",
    "crates/ipc/src/activation.rs": "04532e292553e3c9c8e185ef7258ed5d39c1b4c2fd18f48e4aa9dc0f9cffa757",
    "crates/ipc/src/activation_metadata_tests.rs": "7937469110a4109f0043a3cbd60def1b91b7e9c3017843bf4b21f05b8a939166",
    "crates/ipc/src/capacity_extent.rs": "6fbb90bb8fd7c0b93a4f9a05b53361d9a47fb63c9cd525092a609346285915cb",
    "crates/ipc/src/completion_capacity.rs": "d8621d727ece697b827ea25999aada1f9a9a9e8d439606a46971a0a7dca1a55e",
    "crates/ipc/src/completion_capacity_tests.rs": "693d5dfb9db4a7f30d6bf2bc893386c77b07c021225fffa92c40eee21adc9e0d",
    "crates/ipc/src/completion_contract_migration.rs": "97589811c2f7903163ed0b0d5f72320b0042b926b71114751588696adebed85a",
    "crates/ipc/src/completion_database.rs": "3a559d726d0a52ee0c1b613787576fe352f2a0c78cdf56a8a421b130018aa6d1",
    "crates/ipc/src/completion_database_tests.rs": "be19735000515561a86222ffd1b134b808bfd6485661468916adf9730012e33b",
    "crates/ipc/src/completion_grants.rs": "fd038130e82dd8840edd0df399e1db4b23297dd8c4cd3eff6a39c8c0170981dc",
    "crates/ipc/src/completion_inodes.rs": "45aeb590285d53069b401123ced4beb88cf89bfa987278e8fc486722ee5d4535",
    "crates/ipc/src/completion_installer.rs": "bb52e24f40b71f458fded15744739e71913f917467cbdc31b1551792be95d3eb",
    "crates/ipc/src/completion_legacy.rs": "8e95b6688e99ebac98bfde998c8e735db2dcbb3c990ab55b619e435424f3d17f",
    "crates/ipc/src/completion_legacy_requalification.rs": "b94130f4c03fe3ae878d9088b95d50a13f3f4086e29e9c3aa79cff553f49ed65",
    "crates/ipc/src/completion_maintenance.rs": "97e0c92dfbc1b4ffe2b72d6c9641edbc2bdb0c4b05ed50a52da4bc6b93f7e228",
    "crates/ipc/src/completion_maintenance_extension.rs": "16a5a52424099d25a25e828569a5ba3e0a1b6491aff574312fd593f9d31aafe4",
    "crates/ipc/src/completion_runtime_policy.rs": "f4f032a2239cef89ec73509731c68fa381021faefa48726bd07cddf990ef867c",
    "crates/ipc/src/completion_snapshot.rs": "f5c3843797546b4bd8f66e1df0b4db2f46d2139734018b7efad16a38b067d0ff",
    "crates/ipc/src/completion_startup.rs": "d408a15099bfd0d9b8fa34ef49c8e57a82254e7aef5849ecc249983af631bba7",
    "crates/ipc/src/completion_usage.rs": "45b5360b4e1f842bb6e970e538f81ab06a494c9ccb9fc7aee0fb24b97514a062",
    "crates/ipc/src/custody_watch.rs": "4edd0f12431faff3632a92e776a26c77bf9333759a0a53abb7e2e66c5d1686b0",
    "crates/ipc/src/genesis.rs": "458f032f6f5e2099c49d4f21e3fd6e9c5aac61ba6744a8ec530f299d5c541399",
    "crates/ipc/src/host_custody.rs": "94398ac3379be0288f96c668d33ab84b15f5fd3d3929bf3fa29584e6caa09ccb",
    "crates/ipc/src/lib.rs": "d4f7e03ca84f76a2c87b95cdb06bfd77d8ab0cb3accefc411888a5d5c15062b9",
    "crates/ipc/src/migration.rs": "cf99b10955a2852db0a3dc58172361eb6a604d3f6ce88706efb760156b1b83b5",
    "crates/ipc/src/migration_activation.rs": "f352c31e6506b3af74804de84438892e1a8f4f9e3c848fba1e4fd2c24e721860",
    "crates/ipc/src/migration_admission.rs": "06df4791fdb293c99c624749f36c3452ca3224bc22c2b9084afc6b8fab96b3c0",
    "crates/ipc/src/migration_mediation.rs": "0847739efc645e668a61655f0e54e8a9218565e1460838dbf7bca88e7e9a4f07",
    "crates/ipc/src/online.rs": "0297b656b4d42df5e19ceae3e1bf10a59378efdb5564f2aa53c34f48a6e4da9e",
    "crates/ipc/src/owned_socket.rs": "cbb474064591062a892db13c7bfb1615ef5ec65d1278def9f73529c3be98772a",
    "crates/ipc/src/platform.rs": "c65ccdcc1b60dd42a7ec3f2f94593c34bb07cdfba1d4b8921885e43b960b218b",
    "crates/ipc/src/production.rs": "858bd361696644ca76967a9e416404d35b8a2cc023bced91b4fa9d7f5d75ee73",
    "crates/ipc/src/read_endpoint.rs": "772c9a429e69c64037f7518870823bd5b1005f37469fc2e5c5a95ff70dad33ac",
    "crates/ipc/src/reserved_snapshot.rs": "711033a78b9fdbfb5637ac03a201296e79f0b6cd81beb491deaae274941977fa",
    "crates/ipc/src/reserved_snapshot_tests.rs": "691143881e6aad86760a9b2a00edcb149fb86ecef8f987fc0604087451609faf",
    "crates/ipc/src/runtime_host.rs": "633ffe8e91caf171f9f981239671873a8adc5bc3287ec1b0f8d5fd4c50b2535d",
    "crates/ipc/src/safe_update.rs": "aaea921d9ec6f652d487b5e482950710bbe10ee9cc275d8098e1ae2b90317616",
    "crates/ipc/tests/support/activation_fixture.rs": "0348211886b3cf3ceec6f71f63f01d68bd62796d4235d29c7fd9ead60df0f455",
    "crates/ipc/tests/support/genesis_fixture.rs": "6a3add587bcb7d2818bdeb8e6568e9b86df0536b0dacf73bd3acc4f818a0c020",
    "crates/linux/Cargo.toml": "687bf6ea162628178ade9fa5c404051ded4bba023bced94bcacac7e050bf37c3",
    "crates/linux/src/lib.rs": "efd5c4dea007875cfc254a2cc5671276eb5542380123858aaec90b04f842a02d",
    "crates/linux/tests/m11_helper_guard.rs": "6c36d2fe0d8ce6759dfc11c86b34c061b34179a05ce94d06bcbe07a3baa05905",
    "crates/linux/tests/policy.rs": "9431fc82674ad61cfdd3f868b6dda6179ba9d5133e5d0ac244db96c06f916ff1",
    "crates/macos/Cargo.toml": "253724c595fead334676919f77a9010b5d86ad179fee169e78354ab773235c03",
    "crates/macos/src/bin/climax-macos-installation.rs": "9ebecc5374205110fc6b4111fef118396766c9af7e56bdd42a0fa9f858bc3deb",
    "crates/macos/src/lib.rs": "01b410552a60daa01999de7001d8f3103d93b38ff9bb78a262eabf0811eab12b",
    "crates/macos/tests/bridge.rs": "90dfef96250d389ef342a7f1097dc477b0a06023b1f642ebc3a94fdd5ace7d72",
    "crates/macos/tests/policy.rs": "23c57c836671ecfc89fb45aed9d49035d80cccbd79ba93dd180cf8884f5f8134",
    "crates/supervisor/Cargo.toml": "3c1986c7414e9deef705cad062fa6136142dc17f7ffd77699a4f6272aca78b3d",
    "crates/supervisor/src/bin/climax-supervisor-fixture.rs": "cb7216a4325dc39b65409e87dd3bcb7b21ca777b9b367b5dc84d6790add00574",
    "crates/supervisor/src/bin/climax-supervisor-ipc.rs": "c8c7d858596b435fc76ea3d79af3b05679bfdc2229d2ceec8a32c31ad14620ea",
    "crates/supervisor/src/bin/climax-supervisor-macos-bridge.rs": "1ce8d3a8ff442708662159346207ad03772314b4ee93dfa46a3cc37bdf280ab1",
    "crates/supervisor/src/bin/climax-supervisor-service.rs": "d206b39cbb916258ac65aacba360da34650b28089dc82b49a9be170aece277bb",
    "crates/supervisor/src/bin/climax-supervisor.rs": "93e4ba9066b61e568805f6cbca05fc17174a2adeafe6b88b9d1f0d0ac685bb84",
    "crates/supervisor/src/bin/verity_qualification.rs": "2799be1eab1b3174775167879c8afdb5d65d04ed6406851c614c81454030f5e8",
    "crates/supervisor/src/continuation_tests.rs": "d082b0b7e95729e5d0b8d80814550733d3924720bc0f200976a50aff9991f27a",
    "crates/supervisor/src/deployment_tests.rs": "1b7861d367478ea8ae6f95d3d975fcee6b9f37f96ab8434c71e617b8ae83cdca",
    "crates/supervisor/src/execution_store.rs": "be528c2e193f6aaa3613b1bd76a991cb3822565536c970971f874bc045d15526",
    "crates/supervisor/src/genesis.rs": "0fce5de859db914fd02e42b02359fdc7427dbb2eb0b9a2b4b60452dc368ae1ef",
    "crates/supervisor/src/harness.rs": "3659bac6ec09e319554236bf51a0bdb310f9af7749207c57cb90dba383d161b6",
    "crates/supervisor/src/inspection_tests.rs": "4a1e0a51df8e00940e278a9e7f4501ca57d4f80b9744fd3b2d657c0c7e1b9274",
    "crates/supervisor/src/ipc.rs": "e0a8fde5dc327d5e3971d52be5aa91ac77b0ecdf3ba5c302c8829768a1bfd7d5",
    "crates/supervisor/src/launch_deadline.rs": "df36bae55a436972c48c6e984aa69b03c31ea11ea691a183c16f817942c5cbb8",
    "crates/supervisor/src/launch_failure.rs": "557f1c8080daa136b85a018adc825b3fe81ec9533c05ab4c0c12f1a1c304ecd6",
    "crates/supervisor/src/lib.rs": "42952ce017153ad8d2fb592ef539854c2b503709264db5adde5af88d2e7c6fae",
    "crates/supervisor/src/macos_bridge.rs": "691772f472b2ab10207563bae41d8dcbbdac75812e6760ca793b163e70f50fe6",
    "crates/supervisor/src/macos_native/mod.rs": "3191b7d1af73c1853ccea473106acd0da591a8215fed4e6d7af6291b26716dc0",
    "crates/supervisor/src/macos_native/prepare.rs": "ae667c8239f011a5b79736732f290f5ade42ca02bf17d6433de54ff466e544cb",
    "crates/supervisor/src/macos_native/running.rs": "e3aecc1f3575a0b76efd9fc017457e36fa0df5a9d8a4fc96e37bc5476d5ea57d",
    "crates/supervisor/src/model.rs": "e9e74ee60c5a2e9a158bb79495a09fd871be41dbf386ae9f1fcc3cb49cdff0ab",
    "crates/supervisor/src/native.rs": "fe0bdc1599144dadadf6169f0803227970c3bd73206a115a101de3ff37419024",
    "crates/supervisor/src/production.rs": "e842bd8b9d5077ef89c72ebd3a2d356b766a7c2dbe85c8cc3317e9818de486e7",
    "crates/supervisor/src/production_idle_tests.rs": "01ad40aaf47dee97d81f9c0612b8c2b2ed3350ddf72bc3195ff6ecc2c8ec2157",
    "crates/supervisor/src/production_policy_tests.rs": "ff0d3b9b659abb6b0fa9a528edc648d2b0490b13a522a33cd90bbb2b7b2c9be1",
    "crates/supervisor/src/recovery.rs": "3dbf629f255e4a121f16aa8c803e7547679f78d87ad9e0f7504ed97b5decc303",
    "crates/supervisor/src/recovery_tests.rs": "d3c650f9f38a94193191cfce8acad76a3f8846a4cc1471f12a23bc0a8d26e564",
    "crates/supervisor/src/storage.rs": "78c5dd0ebb19bd10a9f155de704637781bd9837c898dd0af57cc829102760fce",
    "crates/supervisor/src/storage_capacity.rs": "449ec27b3e867d85aec8ec7c7bdfaf901fdcada6321d925acb8be0498592f050",
    "crates/supervisor/src/storage_capacity_runtime_tests.rs": "30d9e544e9ce6778a484a251a9afbc8ed0e09ca1e5615609d796a8b411390c24",
    "crates/supervisor/src/storage_checkpoint.rs": "703f7cff3088cfae50125e8932ac7636458ff00ebaec4c8ed6b6710c9c4e69c1",
    "crates/supervisor/src/storage_checkpoint_tests.rs": "3e7692a5deb06b753a283dbe78ba07509bda64cbf7092b9d703d4a93a98bafff",
    "crates/supervisor/src/storage_completion_bounds_tests.rs": "8bae4799b013f8bb1c61c49bd375622e0bfb58b5747bae1a7a1e0ec3ec27b845",
    "crates/supervisor/src/storage_retention.rs": "c9381dfb86e2a0e9176b2755a9235741a9dd34f9a705c6a5dcc756cf5946ef81",
    "crates/supervisor/src/supervisor.rs": "60377bbc76b47ddd78c85a75f1636c4cff32f3ce86f4e8cae4c7b6053e84977f",
    "crates/supervisor/src/supervisor_checkpoint.rs": "cc61ab087d0498c6a01fc40920fb33c9a7ddfa60ab0020d9bd12258ba4d739bc",
    "crates/supervisor/src/workload_client.rs": "fa534a08b2937d460b291ba0c91b2881af9bd7e98928a15d20f56d5d112eb215",
    "crates/supervisor/tests/local_ipc.rs": "a75149969e0a48cfafabec752a95f53cf9d7d1325a0001dcf2db9010da96a95a",
    "crates/supervisor/tests/qualification.rs": "8c91cb460cb9001bc5d68fb464bb0da4b75a41e5a1e13c39faa587cf84411458",
    "crates/updater/Cargo.toml": "9dca3680b1b307e454800917c606aeb389b552f5354a1c66268cec09f87a1e35",
    "crates/updater/src/lib.rs": "583ad326ce001bae8b1d8ed5a8da94ca21f7d5552fc846170f26b14f0227b76a",
    "rust-toolchain.toml": "887f9be066a15585a2c583578e84b0fcb541126d81546276bad3d2ff00d61167",
    # These checked-in corpora are compiled into native Rust test targets.
}


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def integer(value, minimum=0, maximum=UINT):
    need(type(value) is int and minimum <= value <= maximum,
         'completion_calculation_integer')
    return value


def add(*values):
    return integer(sum(integer(value) for value in values))


def mul(a, b):
    return integer(integer(a) * integer(b))


def ceildiv(a, b):
    integer(a); integer(b, 1)
    return add(a, b - 1) // b


def aligned(value):
    return mul(ceildiv(value, PAGE), PAGE)


def literal(value):
    return len(canonical(value))


def object_bytes(fields):
    """Canonical object size from literal keys and bounded encoded values."""
    need(type(fields) is dict and all(type(k) is str for k in fields),
         'completion_calculation_object')
    return add(2, max(0, len(fields) - 1),
               *[add(literal(key), 1, integer(value)) for key, value in fields.items()])


def quoted_record(name):
    # codec::record retains [definition, original JSON bytes as a JSON string].
    # A valid JSON document contains no raw string control bytes; quoting its
    # quotes/backslashes/whitespace can at most double its admitted byte count.
    return add(literal([name, '']), mul(2, RECORD_BYTES[name]))


def schema_bounds(root):
    """Reproduce record ceilings from exact checked-in schemas, not samples."""
    root = Path(root)
    schemas = {}
    for version in (1, 2):
        name = f'schemas/climax/v{version}/contracts.schema.json'
        raw = (root / name).read_bytes()
        need(hashlib.sha256(raw).hexdigest() == SOURCE_PINS.get(name),
             'completion_calculation_schema_changed')
        schemas[version] = json.loads(raw)

    safe_patterns = {
        r'^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}(?![\s\S])',
        r'^(0|[1-9][0-9]{0,19})(?![\s\S])',
        r'^[0-9a-f]{64}(?![\s\S])', r'^[0-9a-f]{32}(?![\s\S])',
        r'^[0-9a-f]{40}(?![\s\S])', r'^([0-9a-f]{2})*(?![\s\S])',
    }

    def bound(value, version, seen=()):
        if '$ref' in value:
            ref = value['$ref']
            current = 1 if ref.startswith('urn:climax:contracts:1#/$defs/') else version
            need(ref.startswith(('#/$defs/', 'urn:climax:contracts:1#/$defs/')),
                 'completion_calculation_schema_vocabulary')
            name = ref.rsplit('/', 1)[1]
            key = (current, name)
            need(key not in seen, 'completion_calculation_schema_cycle')
            return bound(schemas[current]['$defs'][name], current, seen + (key,))
        cap = min(CANONICAL, integer(value.get('x-climax-canonical-max-bytes', CANONICAL), 1))
        if 'const' in value:
            result = literal(value['const'])
        elif 'enum' in value:
            result = max(literal(item) for item in value['enum'])
        elif value.get('type') == 'object':
            need(value.get('additionalProperties') is False
                 and set(value['properties']) == set(value['required']),
                 'completion_calculation_schema_vocabulary')
            result = object_bytes({key: bound(item, version, seen)
                                   for key, item in value['properties'].items()})
        elif value.get('type') == 'array':
            count = integer(value['maxItems'])
            result = add(2, max(0, count - 1), mul(count, bound(value['items'], version, seen)))
        elif value.get('type') == 'string':
            # Generic characters require six-byte JSON escapes; the native
            # byte ceiling also bounds the number of such characters.
            width = 1 if value.get('pattern') in safe_patterns else 6
            result = add(2, mul(min(integer(value.get('maxLength', 262144)), 262144), width))
        elif value.get('type') == 'integer':
            result = max(len(str(value.get('minimum', 0))), len(str(value.get('maximum', UINT))))
        elif value.get('type') == 'boolean':
            result = 5
        elif value.get('type') == 'null':
            result = 4
        elif 'oneOf' in value:
            result = max(bound(item, version, seen) for item in value['oneOf'])
        else:
            raise ValueError('completion_calculation_schema_vocabulary')
        # Additional oneOf restrictions on a closed object only narrow it.
        return min(cap, result)

    return {name: max(bound(schema['$defs'][name], version)
                      for version, schema in schemas.items() if name in schema['$defs'])
            for name in RECORD_BYTES}


def counts(commands=COMMANDS, retained=STREAM, chunk=CHUNK):
    integer(commands, 1, COMMANDS); integer(retained, 1, STREAM); integer(chunk, 1, CHUNK)
    # Full chunks plus at most one partial per command and stream. Counting a
    # full chunk and every partial simultaneously is deliberately conservative.
    batches = mul(2, add(ceildiv(retained, chunk), commands))
    output = add(batches, 1)  # shared, once-only truncation marker
    progress = add(mul(2, commands), output,
                   2,  # final observation + at most one residue observation
                   1, 1, 1, 1)  # cancel, destroy, reconcile, original fence
    status = add(progress, 2)  # prepared and consumed are distinct evidence
    collect = add(batches, 1)  # each immutable batch plus exactly one EOF
    supervisor_tail = add(progress, status, collect)
    # Each changed native receipt can produce one durable broker settlement.
    # Repeated identical receipts do not mutate the broker image. A consumption
    # observation, cancellation intent, prestart T2 and original retry/absence
    # collection each receive their own allowance.
    receipts = add(progress, 1)
    collections = add(collect, 2)  # prestart EOF / unconsumed retry closure
    broker_tail = add(receipts, collections, 1, 1, 1)
    return {'commands': commands, 'retained_bytes_per_stream': retained,
            'chunk_bytes': chunk, 'output_batches': batches, 'output_events': output,
            'progress_events': progress, 'status_observations': status,
            'collection_events': collect, 'receipt_observations': receipts,
            'broker_collection_events': collections,
            'supervisor_tail_events': supervisor_tail,
            'supervisor_tail_exchanges': add(status, collect, 2),
            'broker_tail_events': broker_tail,
            'initial_grants': {'broker': 2, 'supervisor': 2}}


def sqlite_growth(payload, records, *, trees):
    """Incremental append bound using the pinned checkpoint page argument.

    Existing immutable rows remain allocated. New payload needs overflow pages,
    one rounded tail and at most two B-tree pages per new row/index record. The
    bound covers the append before existing rows are reclaimed. Five
    participants per level, 33 levels and two root pages are the existing
    conservative balancing allowance. Freed participants
    are reused before extending EOF, so this allowance is charged once over
    the sequence, while all inserted records/payload accumulate.
    """
    integer(payload); integer(records, 1); integer(trees, 1, 3)
    metadata = mul(512, records)  # exact source calculation's row/key/header slack
    overflow = add(ceildiv(add(payload, metadata), OVERFLOW_PAYLOAD), records)
    btree = add(mul(2, records), mul(2, trees))
    balancing = mul(trees, add(mul(5, 33), 2))
    pages = add(overflow, btree, balancing, 2)
    return {'payload_bytes': payload, 'records': records, 'mutated_trees': trees,
            'record_metadata_bytes': metadata, 'overflow_pages': overflow,
            'btree_pages': btree, 'balancing_pages': balancing,
            'pages': pages, 'bytes': mul(pages, PAGE)}


def supervisor_payload(c):
    control = object_bytes({'kind': literal('control'), 'request': add(2, mul(2, WIRE)),
                            't0_hex': add(2, mul(2, RECORD_BYTES['t0'])),
                            'now_ms': 16, 'rejected': 5,
                            'current_identity': RECORD_BYTES['identity']})
    output = object_bytes({'kind': literal('output'), 'key': 66,
                           'stdout_hex': add(2, mul(2, CHUNK)),
                           'stderr_hex': add(2, mul(2, CHUNK)), 'truncated': 5})
    observation = object_bytes({'kind': literal('observe'), 'key': 66,
                                'facts': RECORD_BYTES['facts'], 'state': literal('possible_start')})
    # Native start/completion evidence has the existing checked 1MiB canonical
    # journal ceiling. Its variable workload/material records are not guessed.
    controls = c['supervisor_tail_exchanges']
    payload = add(mul(controls, control), mul(2 * COMMANDS, CANONICAL),
                  mul(c['output_events'], output), mul(2, observation),
                  CANONICAL,  # one full original prestart/retry fence record
                  object_bytes({'kind': literal('reconcile'), 'key': 66}))
    return {'control_bytes': control, 'output_bytes': output,
            'observe_bytes': observation, 'native_event_bytes': CANONICAL,
            'tail_payload_bytes': payload}


def broker_image(c):
    last = object_bytes({'cursor': 16, 'next_cursor': 16, 'stdout_bytes': 16,
                         'stderr_bytes': 16, 'eof': 5, 'output_digest': 66})
    collection = object_bytes({'schema': literal('climax.broker-output-collection/1'),
        'evidence_kind': literal('retry_fence'), 'owner': RECORD_BYTES['owner'],
        'attempt_id': 130, 'plan_digest': 66, 'endpoint': RECORD_BYTES['component'],
        'cursor': 16, 'stdout_bytes': 16, 'stderr_bytes': 16, 'eof': 5,
        'chain_sha256': 66, 'last_batch': last, 'receipt_sha256': 66, 'floor_sha256': 66})
    retry = object_bytes({'owner': RECORD_BYTES['owner'], 'plan_digest': 66,
                           'attempt_id': 130, 'actor': 130, 'proof_ref': 130,
                           'query_contract': 66, 'absent_predicate': 66})
    # Reserve whole replacement records even when the prior value is already
    # present. Positive image deltas, including numeric-width changes, therefore
    # cannot exhaust this allowance by alternating smaller/larger receipts.
    receipt_change = add(quoted_record('receipt'), mul(2, quoted_record('t2')))
    tail = add(mul(c['receipt_observations'], receipt_change),
               quoted_record('consumption'), quoted_record('prestart-evidence'),
               quoted_record('t2'), mul(c['broker_collection_events'], add(68, collection)),
               retry, 132,  # original absence-proof array comma and retry actor
               mul(c['broker_tail_events'], 48))  # revision/sequence/clock widths
    attempt = object_bytes({'permit': quoted_record('t1'), 'consumption': 4,
                             'receipt': 4, 'settlement': 4, 'recoveries': 2})
    issue = add(attempt, 1, mul(2, 131), 48)  # array comma, nonce/id sets, counters
    admission = object_bytes({'plan': quoted_record('plan'), 'request': quoted_record('public-request'),
        't0': quoted_record('t0'), 'prestart': 4, 'settlement': 4,
        'cancel_requested': 5, 'retry_actor': 4, 'attempts': 2,
        'online_evidence': add(2, mul(2, RECORD_BYTES['signed-evidence'])),
        'offline_caller': add(2, mul(2, CANONICAL))})
    # A validated one-to-one principal link gives at most the original + one
    # alias. The native evidence owner, claim and map keys are separately charged.
    admission = add(admission, 132, quoted_record('retry-claim'), 68,
                    RECORD_BYTES['owner'], 132, mul(2, 135), 48)
    return {'collection_row_bytes': collection, 'receipt_change_bytes': receipt_change,
            'tail_growth_bytes': tail, 'admission_growth_bytes': admission,
            'issue_growth_bytes': issue, 'profile_growth_bytes': add(tail, admission, issue)}


def verify_source(source, *, source_pins=None):
    pins = SOURCE_PINS if source_pins is None else source_pins
    need(type(pins) is dict and pins
         and all(isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value)
                 for value in pins.values()), 'completion_calculation_source_changed')
    need(type(source) is dict and type(source.get('files')) is list and SOURCE_PINS,
         'completion_calculation_source')
    rows = source['files']
    need(all(type(row) is dict and set(row) == {'path', 'sha256'} for row in rows),
         'completion_calculation_source')
    indexed = {row['path']: row['sha256'] for row in rows}
    need(len(indexed) == len(rows) and all(indexed.get(name) == digest
         for name, digest in pins.items()), 'completion_calculation_source_changed')
    native = lambda name: name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml') or (
        name.startswith('crates/') and (name.endswith(('.rs', '.sql')) or name.endswith('/Cargo.toml')))
    need(all(name in pins for name in SOURCE_PINS if name in indexed and not native(name))
         and {name for name in indexed if native(name)} == {name for name in pins if native(name)},
         'completion_calculation_source_changed')
    return True


def calculate(source, source_sha256, native_images, platform, broker_format, *, profile=EXECUTION_PROFILE, source_pins=None):
    """Deterministic recipe; native receipt production is a separate step."""
    verify_source(source,source_pins=source_pins)
    pins=SOURCE_PINS if source_pins is None else source_pins
    need(platform in PLATFORMS and profile == EXECUTION_PROFILE,
         'completion_calculation_profile')
    need(broker_format in ('climax.broker-store/1', 'climax.broker-store/2'),
         'completion_calculation_format')
    ordinary_images = {'bin/climax-broker-service', 'bin/climax-supervisor-service',
                       'bin/climax-workload-launcher'}
    administrative = 'bin/climax-admin-launcher' in native_images
    need(set(native_images) == ordinary_images | ({'bin/climax-admin-launcher'} if administrative else set()),
         'completion_calculation_images')
    c = counts(); payload = supervisor_payload(c); image = broker_image(c)
    supervisor_tail = sqlite_growth(payload['tail_payload_bytes'], c['supervisor_tail_events'], trees=2)
    supervisor_write = sqlite_growth(CANONICAL, 1, trees=2)
    supervisor_credit = add(supervisor_tail['bytes'], mul(2, supervisor_write['bytes']))
    need(supervisor_credit < 128 * CANONICAL, 'completion_calculation_supervisor_ceiling')
    pooled = broker_format == 'climax.broker-store/2'
    broker_tail = sqlite_growth(mul(c['broker_tail_events'], IMAGE),
                                mul(2, c['broker_tail_events']), trees=2)
    broker_write = sqlite_growth(IMAGE, 2, trees=2)
    broker_credit = 0 if pooled else add(broker_tail['bytes'], mul(2, broker_write['bytes']))
    # /1's append-only full images require a real multi-GiB envelope. Two such
    # envelopes admit one existing bounded history + one full new original;
    # maintenance has its own single-write database credit. This is an explicit
    # finite package storage ceiling, not SQLite's ~16TiB maximum or a sample.
    broker_ceiling = 64 * CANONICAL if pooled else aligned(add(mul(2, broker_credit), broker_write['bytes']))
    need(broker_ceiling <= (2**32 - 2) * PAGE, 'completion_calculation_broker_ceiling')
    from completion_storage import physical_bounds
    store_bounds = [
        ('broker', broker_ceiling, 0 if pooled else broker_write['bytes'],
         {'events': UINT, 'attempts': UINT, 'exchanges': UINT}),
        ('supervisor', 128 * CANONICAL, supervisor_write['bytes'],
         {'events': 100000, 'attempts': 2048, 'exchanges': 16384}),
    ]
    if administrative:
        admin_write = sqlite_growth(CANONICAL, 1, trees=2)
        # Capture emits full chunks and at most one partial per command/stream.
        # Retained hex bytes are charged once. Allow one truncation marker,
        # start, completion, cancellation, interrupted recovery and fence.
        admin_events = 2 * (ceildiv(STREAM, ADMIN_CHUNK) + COMMANDS) + 1 + COMMANDS + 5
        admin_tail = sqlite_growth(CANONICAL + 4 * STREAM + 512 * admin_events, admin_events, trees=2)
        admin_credit = add(admin_tail['bytes'], mul(2, admin_write['bytes']))
        store_bounds.append(('admin', 256 * CANONICAL, admin_write['bytes'],
                             {'events': ADMIN_EVENTS, 'attempts': ADMIN_OWNERS, 'exchanges': 0}))
    stores = {}
    for name, maximum, write, limits in store_bounds:
        physical = physical_bounds(name, maximum, broker_format)
        stores[name] = {'limits': limits, 'image_limit_bytes': IMAGE if name == 'broker' else None,
            'database': {'max_bytes': maximum, 'write_bytes': write,
                         'allocation_model': ('broker-checkpoint-preallocated/1' if pooled
                                              else 'broker-legacy-append/1') if name == 'broker' else None},
            'write_bytes': physical['write_bytes'], 'write_inodes': physical['write_inodes']}
    parts = []; minimum = []
    for name, tail, credit, exchanges in (
        ('broker', 0 if pooled else broker_tail['bytes'], broker_credit, 0),
        ('supervisor', supervisor_tail['bytes'], supervisor_credit, c['supervisor_tail_exchanges'])):
        spec = stores[name]; window = spec['write_bytes']; inodes = spec['write_inodes']
        events = c[name + '_tail_events']
        # Successful writes drain the WAL and retire reserved snapshot copies.
        # Net retained growth is database pages plus bounded SHM/floor files.
        auxiliary = 4 * CANONICAL
        minimum.append({'store': name, 'bytes': aligned(add(window, tail, auxiliary)),
            'inodes': mul(2, inodes), 'slots': {'events': events, 'attempts': 0, 'exchanges': exchanges},
            'database_growth_bytes': tail})
        parts.append({'store': name, 'bytes': aligned(add(mul(2, window), credit, mul(2, auxiliary))),
            'inodes': mul(4, inodes), 'slots': {'events': add(events, 2),
            'attempts': 1, 'exchanges': add(exchanges, 2) if name == 'supervisor' else 1},
            'database_growth_bytes': credit})
    calculation = {'schema': SCHEMA, 'execution_profile': profile, 'source_pins': pins,
        'record_bounds': RECORD_BYTES, 'counts': c, 'supervisor_payload': payload,
        'broker_image': image, 'supervisor_tail_database': supervisor_tail,
        'supervisor_write_database': supervisor_write, 'broker_tail_database': broker_tail,
        'broker_write_database': broker_write, 'broker_storage_ceiling': broker_ceiling,
        'retained_originals': {'unresolved_tails_per_original': 1, 'new_commands_max': COMMANDS,
            'broker_uncollected_plus_future_batches_max': c['output_batches'],
            'completed_history': 'exclude-only-native-broker-completion-or-durable-EOF-proof',
            'initial_completed_capacity': 'same-original-full-profile-admit-retire-release-sequentially-before-unfinished',
            'consumed_stopped_tail': 'no-native-effects-resumed;reserve-reconciliation-collection-settlement',
            'historical_commands': 'closed-history-preserved;unfinished-grants-require-current-envelope',
            'profile': profile, 'authenticated_inspection_required': True},
        'admin': 'not_qualified'}
    def derivation(route, detail):
        return {'schema': 'climax.completion-bound-derivation/1', 'source_sha256': source_sha256,
            'native_images': native_images, 'route': route, 'complete': True,
            'basis': 'calculated_source_bound', 'calculation': detail}
    ordinary = derivation('ordinary', calculation)
    profiles = [{'name': 'source-separated-ordinary-v1', 'route': 'ordinary',
        'derivation_sha256': sha(ordinary), 'image_growth_bytes': image['profile_growth_bytes'],
        'parts': parts, 'completion_minimum': {'image_growth_bytes': image['tail_growth_bytes'], 'parts': minimum}}]
    derivations = [ordinary]
    if administrative:
        spec = stores['admin']; window = spec['write_bytes']; inodes = spec['write_inodes']
        auxiliary = 4 * CANONICAL
        tail = admin_tail['bytes']
        proof = derivation('admin', {
            'schema': SCHEMA, 'source_pins': pins, 'chunk_bytes': ADMIN_CHUNK,
            'commands': COMMANDS, 'retained_bytes_per_stream': STREAM,
            'progress_events': admin_events, 'initial_grants': 2,
            'tail_database': admin_tail, 'write_database': admin_write,
        })
        derivations.append(proof)
        # The broker reservation on the privileged path conservatively uses
        # the ordinary completion envelope; the physical owner is separate.
        profiles.append({'name': 'source-administrative-v1', 'route': 'admin',
            'derivation_sha256': sha(proof), 'image_growth_bytes': image['profile_growth_bytes'],
            'parts': [parts[0], {'store': 'admin',
                'bytes': aligned(add(mul(2, window), admin_credit, mul(2, auxiliary))),
                'inodes': mul(4, inodes),
                'slots': {'events': admin_events + 2, 'attempts': 1, 'exchanges': 0},
                'database_growth_bytes': admin_credit}],
            'completion_minimum': {'image_growth_bytes': image['tail_growth_bytes'],
                'parts': [minimum[0], {'store': 'admin', 'bytes': aligned(add(window, tail, auxiliary)),
                    'inodes': mul(2, inodes), 'slots': {'events': admin_events, 'attempts': 0, 'exchanges': 0},
                    'database_growth_bytes': tail}]}})
    for name, spec in stores.items():
        growth = spec['database']['write_bytes']
        if name == 'supervisor' and pooled:
            # Supervisor storage_retention::MAX_IMAGE is source-pinned. Its
            # protected checkpoint coexists with the original journal until
            # floor publication, so budget the entire indivisible insert.
            growth = sqlite_growth(24 * CANONICAL, 1, trees=2)['bytes']
        elif name == 'admin' and pooled:
            growth = sqlite_growth(ADMIN_CHECKPOINT, 1, trees=2)['bytes']
        detail = {'schema': SCHEMA, 'source_pins': pins, 'store': name,
            'database': spec['database'], 'physical': physical_bounds(name, spec['database']['max_bytes'], broker_format),
            'admission': 'one-native-write-with-actual-before-after-credit-check',
            'image_credit': CANONICAL if name == 'broker' else 0,
            'larger_policy_replacements': 'refused-before-native-mutation',
            'original_completion_credit': 'unavailable-to-maintenance'}
        if growth != spec['database']['write_bytes']:
            detail['checkpoint_database_growth_bytes'] = growth
        proof = derivation('maintenance', detail); derivations.append(proof)
        profiles.append({'name': 'source-' + name + '-maintenance-v1', 'route': 'maintenance',
            'derivation_sha256': sha(proof), 'image_growth_bytes': detail['image_credit'],
            'parts': [{'store': name, 'bytes': aligned(add(spec['write_bytes'], spec['database']['max_bytes'])),
                       'inodes': spec['write_inodes'],
                       'slots': {'events': 1, 'attempts': 0, 'exchanges': 0 if name == 'admin' else 1},
                       'database_growth_bytes': growth}]})
    return {'stores': stores, 'profiles': profiles, 'derivations': derivations,
            'max_owners': 4096, 'calculation': calculation}


def verify_calculation(evidence, source, *, profile=EXECUTION_PROFILE, source_pins=None):
    """Reject edited bounds even if their JSON digests were recomputed."""
    calculated = calculate(source, evidence['source_sha256'], evidence['native_images'],
                           evidence['platform'], evidence['broker_format'], profile=profile, source_pins=source_pins)
    need(all(evidence[key] == calculated[key] for key in ('stores', 'profiles', 'derivations', 'max_owners')),
         'completion_calculation_changed')
    return calculated
