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
from peft import LoraConfig, get_peft_model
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

    train, temp = train_test_split(samples, test_size=0.2, random_state=42)
    val, test = train_test_split(temp, test_size=0.5, random_state=42)
    return Dataset.from_list(train), Dataset.from_list(val), Dataset.from_list(test)

model_id = 'Qwen/Qwen3-Embedding-0.6B'
model = SentenceTransformer(
    # model_id,
    "models/qwen-finetune/final_no_id_10_epochs",
    device="cuda" if torch.cuda.is_available() else "cpu",
    trust_remote_code=True
)

model.eval()

train_data, val_data, test_data = get_mitre_advanced_samples()
train_data_no_label = train_data.remove_columns(["label"])
val_data_no_label = val_data.remove_columns(["label"])

import pandas as pd
import faiss
from collections import defaultdict

def build_hybrid_faiss_index(
    model,
    train_dataset,
    mitre_data,
    max_proc_per_label=3
):
    corpus_texts = []
    corpus_meta = []

    proc_counter = defaultdict(int)
    added_tech = set()

    train_labels = set(sample["label"] for sample in train_dataset)
    for tech in mitre_data.get_techniques():
        if not tech.get("description"):
            continue

        label = tech["external_references"][0]["external_id"]
        if label not in train_labels:
            continue

        text = f"{tech['description']}"

        corpus_texts.append(text)
        corpus_meta.append({
            "label": label,
            "type": "technique",
            "name": tech["name"]
        })

        added_tech.add(label)

    for sample in train_dataset:
        label = sample["label"]

        if proc_counter[label] >= max_proc_per_label:
            continue

        corpus_texts.append(sample["anchor"])
        corpus_meta.append({
            "label": label,
            "type": "procedure",
        })

        proc_counter[label] += 1

    print(f"Index size: {len(corpus_texts)} entries")

    embeddings = model.encode(
        corpus_texts,
        batch_size=32,
        show_progress_bar=True,
        convert_to_numpy=True,
        normalize_embeddings=True
    )

    index = faiss.IndexFlatIP(embeddings.shape[1])
    index.add(embeddings)

    return index, corpus_meta


def retrieve_with_label_voting(
    model,
    index,
    corpus_meta,
    query,
    top_k=10
):
    query_emb = model.encode(
        [query],
        convert_to_numpy=True,
        normalize_embeddings=True
    )

    D, I = index.search(query_emb, top_k)

    label_scores = defaultdict(float)

    for score, idx in zip(D[0], I[0]):
        label = corpus_meta[idx]["label"]
        label_scores[label] = max(label_scores[label], float(score))

    ranked = sorted(
        label_scores.items(),
        key=lambda x: x[1],
        reverse=True
    )

    return ranked


def evaluate_label_recall(
    model,
    index,
    corpus_meta,
    test_dataset,
    mitre_data,
    k=5
):
    correct = 0

    for sample in test_dataset:
        query = sample["anchor"]

        # get GT label
        gt_label = None
        for tech in mitre_data.get_techniques():
            if tech["description"] and tech["description"] in sample["positive"]:
                gt_label = tech["external_references"][0]["external_id"]
                break

        if gt_label is None:
            continue

        preds = retrieve_with_label_voting(
            model,
            index,
            corpus_meta,
            query,
            top_k=k
        )

        pred_labels = [p[0] for p in preds[:k]]
        if gt_label in pred_labels:
            correct += 1

    print(f"Label Recall@{k}: {correct / len(test_dataset):.4f}")

print("🔨 Building hybrid FAISS index...")
index, corpus_meta = build_hybrid_faiss_index(
    model,
    train_data,
    mitre_attack_data,
    max_proc_per_label=3
)

print("🧪 Evaluating retrieval...")
evaluate_label_recall(
    model,
    index,
    corpus_meta,
    test_data,
    mitre_attack_data,
    k=1
)
evaluate_label_recall(
    model,
    index,
    corpus_meta,
    test_data,
    mitre_attack_data,
    k=3
)
evaluate_label_recall(
    model,
    index,
    corpus_meta,
    test_data,
    mitre_attack_data,
    k=5
)
