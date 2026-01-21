import stix2
from stix2 import MemoryStore
from stix2.properties import ReferenceProperty
from mitreattack.stix20 import MitreAttackData

def patch_clean(self, value, allow_custom=True):
    return str(value), True

ReferenceProperty.clean = patch_clean
stix2.properties._validate_id = lambda *args, **kwargs: None

def mitre_data(data_path:str = "/home/cds/VARDiff/MITRE/src/dataset/enterprise-attack.json"):
    mem_store = MemoryStore()
    mem_store.load_from_file(data_path)
    mitre_attack_data = MitreAttackData(src=mem_store)
    return mitre_attack_data
