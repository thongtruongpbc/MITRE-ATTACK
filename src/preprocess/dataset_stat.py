import stix2
from stix2 import MemoryStore
from stix2.properties import ReferenceProperty

def patch_clean(self, value, allow_custom=True):
    return str(value), True

ReferenceProperty.clean = patch_clean
stix2.properties._validate_id = lambda *args, **kwargs: None

import faiss
import torch
from datasets import Dataset
from sklearn.model_selection import train_test_split
from sentence_transformers import SentenceTransformer, models, losses
from sentence_transformers.trainer import SentenceTransformerTrainer
from sentence_transformers.training_args import SentenceTransformerTrainingArguments, BatchSamplers
from sentence_transformers.evaluation import TripletEvaluator
from peft import (LoraConfig, PeftModel, get_peft_model,
                  prepare_model_for_kbit_training)
from mitreattack.stix20 import MitreAttackData

mem_store = MemoryStore()
mem_store.load_from_file("enterprise-attack.json")
mitre_attack_data = MitreAttackData(src=mem_store)

def get_mitre_advanced_samples():
    task_prefix = (
        "Instruct: Given a cybersecurity incident description, "
        "retrieve the relevant MITRE ATT&CK technique.\nQuery: "
    )

    all_techs = mitre_attack_data.get_techniques()
    tech_map = {t["id"]: t for t in all_techs}

    parent_to_subs = {}
    for t in all_techs:
        if t.get("x_mitre_is_subtechnique"):
            parent_rel = mitre_attack_data.get_parent_technique_of_subtechnique(t['id'])
            if parent_rel:
                p_id = parent_rel[0].get('id') or parent_rel[0].get('object_id')
                parent_to_subs.setdefault(p_id, []).append(t)

    samples = []

    for tech in all_techs:
        tech_ext_id = tech["external_references"][0]["external_id"]
        procedures = mitre_attack_data.get_procedure_examples_by_technique(tech["id"])

        for proc in procedures:
            anchor = task_prefix + proc["description"]
            target = tech_map.get(proc["target_ref"])
            if not target or not target.get("description"):
                continue

            positive = target["description"]
            hard_negative = None

            if target.get("x_mitre_is_subtechnique"):
                parent = mitre_attack_data.get_parent_technique_of_subtechnique(target["id"])
                if parent:
                    p_id = parent[0].get("id") or parent[0].get("object_id")
                    sibs = [
                        s for s in parent_to_subs.get(p_id, [])
                        if s["id"] != target["id"] and s.get("description")
                    ]
                    if sibs:
                        hard_negative = sibs[0]["description"]


            if not hard_negative:
                phases = target.get("kill_chain_phases", [])
                if phases:
                    tactic = phases[0]["phase_name"]
                    others = [
                        t for t in all_techs
                        if t["id"] != target["id"]
                        and any(p["phase_name"] == tactic for p in t.get("kill_chain_phases", []))
                        and t.get("description")
                    ]
                    if others:
                        hard_negative = others[0]["description"]

            if hard_negative:
                samples.append({
                    "anchor": anchor,
                    "positive": positive,
                    "negative": hard_negative,
                    "label": tech_ext_id,
                })
    print(len(samples))
    train, temp = train_test_split(samples, test_size=0.2, random_state=42)
    val, test = train_test_split(temp, test_size=0.5, random_state=42)
    print(f"Total samples: {len(samples)}")
    print(f"Train samples: {len(train)}")
    print(f"Val samples: {len(val)}")
    print(f"Test samples: {len(test)}")

    return Dataset.from_list(train), Dataset.from_list(val), Dataset.from_list(test)

train, val, test = get_mitre_advanced_samples()
from transformers import AutoTokenizer

tokenizer = AutoTokenizer.from_pretrained("Qwen/Qwen3-0.6-Embedding")

def stat_max_len_token(dataset, field, tokenizer):
    lengths = [
        len(tokenizer(x[field], truncation=False)["input_ids"])
        for x in dataset
    ]
    return {
        "max": max(lengths),
        "mean": sum(lengths) / len(lengths),
        "p95": sorted(lengths)[int(0.95 * len(lengths))]
    }

for name, ds in [("train", train), ("val", val), ("test", test)]:
    print(f"\n[{name.upper()}]")
    for field in ["anchor", "positive", "negative"]:
        stats = stat_max_len_token(ds, field, tokenizer)
        print(f"{field}: {stats}")
