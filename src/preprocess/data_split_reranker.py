from .load_mitre import mitre_data
from datasets import Dataset
from sklearn.model_selection import train_test_split
from collections import Counter
import json
import random

def get_mitre_advanced_samples(data_path:str = "/home/cds/VARDiff/MITRE/src/dataset/enterprise-attack.json", platforms:bool=True):
    mitre_attack_data = mitre_data(data_path=data_path)
    task_prefix = (
        "Instruct: Given a cybersecurity incident description, "
        "retrieve the relevant MITRE ATT&CK technique and subtechnique.\nQuery: "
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
            
            p_platform_str = ""
            if platforms:
                target_platforms = target.get("x_mitre_platforms", [])
                p_platform_str = f"This technique is applicable on {' and '.join(target_platforms)}. " if target_platforms else ""
            
            positive = p_platform_str + target["description"]
            
            hard_negatives_list = []

            if target.get("x_mitre_is_subtechnique"):
                parent = mitre_attack_data.get_parent_technique_of_subtechnique(target["id"])
                if parent:
                    p_id = parent[0].get("id") or parent[0].get("object_id")
                    sibs = [
                        s for s in parent_to_subs.get(p_id, [])
                        if s["id"] != target["id"] and s.get("description")
                    ]
                    if sibs:
                        sampled_sibs = random.sample(sibs, min(len(sibs), 2))
                        for s in sampled_sibs:
                            s_p_str = ""
                            if platforms:
                                s_platforms = s.get("x_mitre_platforms", [])
                                s_p_str = f"This technique is applicable on {' and '.join(s_platforms)}. " if s_platforms else ""
                            hard_negatives_list.append(s_p_str + s["description"])

            if len(hard_negatives_list) < 3:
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
                        needed = 3 - len(hard_negatives_list)
                        sampled_others = random.sample(others, min(len(others), needed))
                        for o in sampled_others:
                            o_p_str = ""
                            if platforms:
                                o_platforms = o.get("x_mitre_platforms", [])
                                o_p_str = f"This technique is applicable on {' and '.join(o_platforms)}. " if o_platforms else ""
                            hard_negatives_list.append(o_p_str + o["description"])

            if hard_negatives_list:
                sample_dict = {
                    "anchor": anchor,
                    "positive": positive,
                    "label": tech_ext_id
                }
                for i in range(3):
                    neg_val = hard_negatives_list[i] if i < len(hard_negatives_list) else hard_negatives_list[0]
                    sample_dict[f"negative_{i+1}"] = neg_val
                
                samples.append(sample_dict)

    label_counter = Counter(s["label"] for s in samples)
    samples = [s for s in samples if label_counter[s["label"]] >= 2]
    
    labels = [s['label'] for s in samples]
    train, temp = train_test_split(samples, test_size=0.2, random_state=42, stratify=labels)

    temp_labels = [t['label'] for t in temp]
    temp_label_counter = Counter(temp_labels)
    temp = [t for t in temp if temp_label_counter[t["label"]] >= 2]
    
    temp_labels = [t['label'] for t in temp]
    val, test = train_test_split(temp, test_size=0.5, random_state=42, stratify=temp_labels)
    
    return Dataset.from_list(train), Dataset.from_list(val), Dataset.from_list(test)


def tram_test_data(test_json_path: str = '/home/cds/VARDiff/MITRE/src/dataset/bootstrap-training-data.json'):
    anchors = []
    labels = []

    with open(test_json_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
        sentences = data.get("sentences", [])

        for s in sentences:
            sentence_text = s.get("text", "")
            mappings = s.get("mappings", [])
            for m in mappings:
                attack_id = m.get("attack_id")

                anchors.append(sentence_text)
                labels.append(attack_id)

    test_data = {
        "anchor": anchors,
        "label": labels
    }

    print(f"#queries = {len(anchors)}")
    print(f"#unique labels = {len(set(labels))}")

    return test_data