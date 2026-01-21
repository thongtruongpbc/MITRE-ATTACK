

import faiss
import pandas as pd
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
mem_store.load_from_file("/home/cds/VARDiff/MITRE/src/dataset/enterprise-attack.json")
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
    "/home/cds/VARDiff/MITRE/models/qwen-finetune/final_no_id_10_epochs_weightedmean",
    device="cuda" if torch.cuda.is_available() else "cpu",
    trust_remote_code=True
)

model.eval()

train_data, val_data, test_data = get_mitre_advanced_samples()
train_data_no_label = train_data.remove_columns(["label"])
val_data_no_label = val_data.remove_columns(["label"])


def build_index_from_train(model, train_dataset):
    unique_corpus = {}
    
    for sample in train_dataset:
        text = sample['positive']
        label = sample['label']
        if text not in unique_corpus:
            unique_corpus[text] = label

    corpus_texts = list(unique_corpus.keys())
    corpus_labels = list(unique_corpus.values())
    
    embeddings = model.encode(
        corpus_texts, 
        batch_size=32, 
        show_progress_bar=True, 
        convert_to_numpy=True,
        normalize_embeddings=True
    )

    dimension = embeddings.shape[1]
    index = faiss.IndexFlatIP(dimension)
    index.add(embeddings)

    corpus_meta = [{"id": label, "text": text} for label, text in zip(corpus_labels, corpus_texts)]
    
    return index, corpus_meta


def evaluate_with_faiss(model, test_data):
    index, corpus_meta = build_index_from_train(model, train_data)
    queries = test_data["anchor"]
    gt_ids = test_data["label"]

    q_emb = model.encode(queries, convert_to_numpy=True, show_progress_bar=True)
    faiss.normalize_L2(q_emb)

    D, I = index.search(q_emb, 5)

    csv_results = []
    for i in range(len(gt_ids)):
        retrieved_idx = I[i][0]
        csv_results.append({
            "test_sample_id": gt_ids[i],
            "test_sample_name": queries[i],
            "retrieved_id_p1": corpus_meta[retrieved_idx]["id"],
            "retrieved_name_p1": corpus_meta[retrieved_idx].get("name", "N/A")
        })

    df = pd.DataFrame(csv_results)
    df.to_csv("test_retrieval_results.csv", index=False, encoding='utf-8')
    print("Saved: test_retrieval_results.csv")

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
            "technique_name": corpus_meta[idx]["text"],
            "score": float(score),
        })
    return results

evaluate_with_faiss(model, test_data)

index, corpus_meta = build_index_from_train(model, train_data)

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
