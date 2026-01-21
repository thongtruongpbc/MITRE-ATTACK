import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import faiss
import pandas as pd
import torch
import argparse
from faiss_db import build_index_from_train_val
from preprocess.data_split import tram_test_data
from sentence_transformers import SentenceTransformer
from transformers import AutoTokenizer, AutoModelForCausalLM
from faiss_db import build_faiss_index, build_index_from_train_val 
from preprocess.data_split import get_mitre_advanced_samples, tram_test_data

reranker_name = "/home/cds/VARDiff/MITRE/src/qwen3-mitre-reranker/checkpoint-2000"

tokenizer = AutoTokenizer.from_pretrained(
    reranker_name,
    padding_side="left"
)

model = AutoModelForCausalLM.from_pretrained(
    reranker_name,
    torch_dtype=torch.float16,
    device_map="auto"
).eval()

token_false_id = tokenizer.convert_tokens_to_ids("no")
token_true_id = tokenizer.convert_tokens_to_ids("yes")

max_length = 8192

PROMPT_INSTRUCTION = (
    "Given a cybersecurity incident description, "
    "retrieve the relevant MITRE ATT&CK technique."
)

prefix = (
    "<|im_start|>system\n"
    "Judge whether the Document meets the requirements based on the Query and the Instruct provided. "
    "Note that the answer can only be \"yes\" or \"no\"."
    "<|im_end|>\n"
    "<|im_start|>user\n"
)

suffix = (
    "<|im_end|>\n"
    "<|im_start|>assistant\n"
    "<think>\n\n</think>\n\n"
)

prefix_tokens = tokenizer.encode(prefix, add_special_tokens=False)
suffix_tokens = tokenizer.encode(suffix, add_special_tokens=False)

def format_instruction(query, doc):
    return (
        f"<Instruct>: {PROMPT_INSTRUCTION}\n"
        f"<Query>: {query}\n"
        f"<Document>: {doc}"
    )

def process_inputs(pairs):
    inputs = tokenizer(
        pairs,
        padding=False,
        truncation="longest_first",
        return_attention_mask=False,
        max_length=max_length - len(prefix_tokens) - len(suffix_tokens),
    )

    for i in range(len(inputs["input_ids"])):
        inputs["input_ids"][i] = (
            prefix_tokens + inputs["input_ids"][i] + suffix_tokens
        )

    inputs = tokenizer.pad(
        inputs, padding=True, return_tensors="pt", max_length=max_length
    )

    for k in inputs:
        inputs[k] = inputs[k].to(model.device)

    return inputs

@torch.no_grad()
def compute_scores(inputs):
    logits = model(**inputs).logits[:, -1, :]
    yes_logits = logits[:, token_true_id]
    no_logits = logits[:, token_false_id]

    probs = torch.stack([no_logits, yes_logits], dim=1)
    probs = torch.nn.functional.log_softmax(probs, dim=1)

    return probs[:, 1].exp().tolist()  # P(yes)

def qwen_rerank(query, doc_ids, corpus_meta, top_n=5):
    pairs = [
        format_instruction(query, corpus_meta[doc_id]["text"])
        for doc_id in doc_ids
    ]

    inputs = process_inputs(pairs)
    scores = compute_scores(inputs)

    ranked = sorted(
        zip(doc_ids, scores),
        key=lambda x: x[1],
        reverse=True
    )

    return ranked[:top_n]

def evaluate_with_faiss(
    model,
    train_data,
    val_data,
    test_data,
    data_type="mitre",
    use_emb_procedures=True
):
    index, corpus_meta = build_index_from_train_val(
        model, train_data, val_data, use_emb_procedures=use_emb_procedures
    )

    if data_type == "tram":
        test_data = tram_test_data()

    queries = test_data["anchor"]
    gt_ids = test_data["label"]

    q_emb = model.encode(
        queries, convert_to_numpy=True, show_progress_bar=True
    )
    faiss.normalize_L2(q_emb)

    TOP_K = 10
    TOP_RERANK = 5

    _, I = index.search(q_emb, TOP_K)

    final_results = []  # list[list[(doc_id, score)]]

    # ===== Stage 2: Qwen3 Reranker =====
    for i, query in enumerate(queries):
        reranked = qwen_rerank(
            query=query,
            doc_ids=I[i].tolist(),
            corpus_meta=corpus_meta,
            top_n=TOP_RERANK
        )
        final_results.append(reranked)

    csv_results = []

    for i in range(len(gt_ids)):
        row = {
            "test_sample_id": gt_ids[i],
            "test_sample_name": queries[i],
        }

        for rank, (doc_idx, score) in enumerate(final_results[i], start=1):
            row[f"retrieved_id_p{rank}"] = corpus_meta[doc_idx]["id"]
            row[f"retrieved_name_p{rank}"] = corpus_meta[doc_idx].get("name", "N/A")
            row[f"rerank_score_p{rank}"] = score

        csv_results.append(row)

    df = pd.DataFrame(csv_results)
    save_path = f"{data_type}_test_rerank_results.csv"
    df.to_csv(save_path, index=False, encoding="utf-8")
    print(f"Saved: {save_path}")

    for k in [1, 3, 5]:
        correct = 0
        for i in range(len(gt_ids)):
            preds = [
                corpus_meta[doc_idx]["id"]
                for doc_idx, _ in final_results[i][:k]
            ]
            if gt_ids[i] in preds:
                correct += 1

        print(f"P@{k}: {correct / len(gt_ids):.4f}")


# def evaluate_with_faiss(model, train_data, val_data, test_data, data_type='mitre', use_emb_procedures=True):
#     index, corpus_meta = build_index_from_train_val(model, train_data, val_data, use_emb_procedures=use_emb_procedures)
#     if data_type == 'tram':
#       test_data = tram_test_data()
#     queries = test_data["anchor"]
#     gt_ids = test_data["label"]
#     q_emb = model.encode(queries, convert_to_numpy=True, show_progress_bar=True)
#     faiss.normalize_L2(q_emb)
#     TOP_K = 10
#     TOP_RERANK = 5

#     D, I = index.search(q_emb, TOP_K)

#     final_results = []

#     for i, query in enumerate(queries):
#         candidate_ids = I[i].tolist()

#         reranked = qwen_rerank(
#             query=query,
#             doc_ids=candidate_ids,
#             corpus_meta=corpus_meta,
#             top_n=TOP_RERANK
#         )

#         final_results.append(reranked)
#     D, I = index.search(q_emb, TOP_RERANK)

#     csv_results = []
#     for i in range(len(gt_ids)):
#         retrieved_idx = I[i][0]
#         csv_results.append({
#             "test_sample_id": gt_ids[i],
#             "test_sample_name": queries[i],
#             "retrieved_id_p1": corpus_meta[retrieved_idx]["id"],
#             "retrieved_name_p1": corpus_meta[retrieved_idx].get("name", "N/A")
#         })

#     df = pd.DataFrame(csv_results)
#     df.to_csv(f"{data_type}_test_retrieval_results.csv", index=False, encoding='utf-8')
#     print("Saved: test_retrieval_results.csv")

#     for k in [1, 3, 5, 10, 20]:
#         correct = 0
#         for i in range(len(gt_ids)):
#             preds = [corpus_meta[j]["id"] for j in I[i][:k]]
#             if gt_ids[i] in preds:
#                 correct += 1
#         print(f"P@{k}: {correct / len(gt_ids):.4f}")


def main():
  parser = argparse.ArgumentParser(
                    prog='ProgramName',
                    description='What the program does',
                    epilog='Text at the bottom of help')
  
  #dataset args
  parser.add_argument('--data_type', type=str, default='mitre-attack')
  parser.add_argument('--data_path', type=str, default='/home/cds/VARDiff/MITRE/src/dataset/enterprise-attack.json')           

  #model args
  parser.add_argument('--finetune', type=bool, default=True)      
  parser.add_argument('--model_id', type=str, default='Qwen/Qwen3-Embedding-0.6B') # model_id == save_path

  # database args
  parser.add_argument('--use_emb_procedures', type=bool, default=True)
  args = parser.parse_args() 
  train_data, val_data, test_data = get_mitre_advanced_samples(args.data_path)
 
  #model
  model = SentenceTransformer(args.model_id)
  evaluate_with_faiss(model, train_data, val_data, test_data, args.data_type, use_emb_procedures=args.use_emb_procedures)

if __name__ == "__main__":
    main()









