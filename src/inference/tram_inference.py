import json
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


def test_embedding(test_json_path: str = '../../bootstrap-training-data.json'):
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

# tram
model_id = 'Qwen/Qwen3-Embedding-0.6B'
model = SentenceTransformer(
    #model_name_or_path=model_id,
    "models/qwen-finetune/final_no_id_10_epochs",
    device="cuda" if torch.cuda.is_available() else "cpu",
    trust_remote_code=True
)

model.eval()

train_data, val_data, test_data = get_mitre_advanced_samples()
train_data = train_data.remove_columns(["label"])
val_data = val_data.remove_columns(["label"])


def build_faiss_index(model):
    all_techs = mitre_attack_data.get_techniques()
    corpus_texts = []
    corpus_meta = []

    for t in all_techs:
        if t.get("description"):
            corpus_texts.append(t["description"])
            corpus_meta.append({
                "id": t["external_references"][0]["external_id"],
                "name": t["name"],
            })

    emb = model.encode(corpus_texts, convert_to_numpy=True, show_progress_bar=True)
    faiss.normalize_L2(emb)

    index = faiss.IndexFlatIP(emb.shape[1])
    index.add(emb)
    return index, corpus_meta

def evaluate_with_faiss(model, test_data):
    index, corpus_meta = build_faiss_index(model)
    queries = test_data["anchor"]
    gt_ids = test_data["label"]

    q_emb = model.encode(queries, convert_to_numpy=True, show_progress_bar=True)
    faiss.normalize_L2(q_emb)

    D, I = index.search(q_emb, 5)

    for k in [1, 3, 5]:
        correct = 0
        for i in range(len(gt_ids)):
            preds = [corpus_meta[j]["id"] for j in I[i][:k]]
            if gt_ids[i] in preds:
                correct += 1
        print(f"P@{k}: {correct / len(gt_ids):.4f}")

def retrieve_incident(model, index, corpus_meta, incident_text, top_k=5):
    query = (
        "Instruct: Given a cybersecurity incident description, "
        "retrieve the relevant MITRE ATT&CK technique.\nQuery: "
        + incident_text
    )

    emb = model.encode([query], convert_to_numpy=True)
    faiss.normalize_L2(emb)

    D, I = index.search(emb, top_k)

    results = []
    for score, idx in zip(D[0], I[0]):
        results.append({
            "technique_id": corpus_meta[idx]["id"],
            "technique_name": corpus_meta[idx]["name"],
            "score": float(score),
        })
    return results

print('zero shot for TRAM data:')
evaluate_with_faiss(model, test_data = test_embedding())

index, corpus_meta = build_faiss_index(model)

example_incidents = (
    # "The attacker used PowerShell to download and execute a malicious script "
    # "from a remote server after gaining initial access."
    "network traffic communicates over a raw socket.",
    "searches for files that are 60mb and less and contain the following extensions: .doc .docx .xls .xlsx .ppt .pptx .exe .zip and .rar.  also runs the echo %APPDATA% command to list the contents of the directory.(Citation: Securelist Sofacy Feb 2018)(Citation: ESET Zebrocy Nov 2018)(Citation: ESET Zebrocy May 2019)  can obtain the current execution path as well as perform drive enumeration.(Citation: Accenture SNAKEMACKEREL Nov 2018) "

)
for example in example_incidents:
  print("Input:", example)
  results = retrieve_incident(model, index, corpus_meta, example, top_k=5)
  for r in results:
      print(r)

 

 
