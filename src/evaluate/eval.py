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



def evaluate_with_faiss(model, train_data, val_data, test_data, data_type='mitre', use_emb_procedures=True, save_path:str = 'test_retrieval_results'):
    index, corpus_meta = build_index_from_train_val(model, train_data, val_data, use_emb_procedures=use_emb_procedures)
    if data_type == 'tram':
      test_data = tram_test_data()
    queries = test_data["anchor"]
    gt_ids = test_data["label"]
    q_emb = model.encode(queries, convert_to_numpy=True, show_progress_bar=True)
    faiss.normalize_L2(q_emb)
    TOP_K = 10

    D, I = index.search(q_emb, TOP_K)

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
    df.to_csv(f"{data_type}_{save_path}.csv", index=False, encoding='utf-8')
    print("Saved")

    for k in [1, 3, 5, 10, 20]:
        correct = 0
        for i in range(len(gt_ids)):
            preds = [corpus_meta[j]["id"] for j in I[i][:k]]
            if gt_ids[i] in preds:
                correct += 1
        print(f"P@{k}: {correct / len(gt_ids):.4f}")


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
  evaluate_with_faiss(model, train_data, val_data, train_data, args.data_type, use_emb_procedures=args.use_emb_procedures, save_path='train_retrieval_results')

  evaluate_with_faiss(model, train_data, val_data, val_data, args.data_type, use_emb_procedures=args.use_emb_procedures, save_path='val_retrieval_results')

  evaluate_with_faiss(model, train_data, val_data, test_data, args.data_type, use_emb_procedures=args.use_emb_procedures, save_path='test_retrieval_results')
  


if __name__ == "__main__":
    main()









