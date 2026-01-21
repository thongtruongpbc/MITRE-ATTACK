# # Requires transformers>=4.51.0
# import stix2
# from stix2 import MemoryStore
# from stix2.base import _STIXBase
# from stix2.properties import ReferenceProperty

# def patch_clean(self, value, allow_custom=True):
#     return str(value), True

# ReferenceProperty.clean = patch_clean
# stix2.properties._validate_id = lambda *args, **kwargs: None
# import numpy as np
# import torch
# import torch.nn.functional as F
# from torch.utils.data import DataLoader
# from sentence_transformers import SentenceTransformer, InputExample, losses, models
# from sentence_transformers.trainer import SentenceTransformerTrainer
# from sentence_transformers.evaluation import InformationRetrievalEvaluator
# from sentence_transformers import (
#     SentenceTransformer,
#     SentenceTransformerTrainer,
#     SentenceTransformerTrainingArguments,
#     SentenceTransformerModelCardData,
# )
# from sentence_transformers.losses import MultipleNegativesRankingLoss
# from sentence_transformers.training_args import BatchSamplers
# from sentence_transformers.evaluation import TripletEvaluator

# from torch import Tensor
# from transformers import AutoTokenizer, AutoModel
# import peft
# import faiss
# from sklearn.model_selection import train_test_split
# # Dataset
# from mitreattack.stix20 import MitreAttackData
# mem_store = MemoryStore()
# mem_store.load_from_file("enterprise-attack.json")
# mitre_attack_data = MitreAttackData(src=mem_store)
# def get_mitre_advanced_samples(filepath="enterprise-attack.json"):
#     mitre_data = mitre_attack_data
#     task_prefix = "Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.\nQuery: "
    
#     all_techs = mitre_data.get_techniques()
#     tech_map = {t['id']: t for t in all_techs}
    
#     parent_to_subs = {}
#     for t in all_techs:
#         if t.get('x_mitre_is_subtechnique'):
#             parent_rel = mitre_data.get_parent_technique_of_subtechnique(t['id'])
#             if parent_rel:
#                 p_id = parent_rel[0].get('id') or parent_rel[0].get('object_id')
#                 parent_to_subs.setdefault(p_id, []).append(t)

#     train_samples = []
#     for tech in all_techs:
#         tech_stix_id = tech['id']
#         tech_ext_id = tech['external_references'][0]['external_id']
#         procedures_rels = mitre_data.get_procedure_examples_by_technique(tech_stix_id)


#         for proc in procedures_rels:
            
#             anchor = task_prefix + proc['description']
            
#             target_stix_id = proc['target_ref']
#             target_obj = tech_map.get(target_stix_id)
#             if not target_obj: continue

#             # POSITIVE
#             positive = f"{target_obj['name']}: {target_obj.get('description', '')}"
#             #hard
#             hard_negative = ""
            
#             if target_obj.get('x_mitre_is_subtechnique'):
#                 parent_rel = mitre_data.get_parent_technique_of_subtechnique(target_stix_id)
#                 if parent_rel:
#                     p_id = parent_rel[0].get('id') or parent_rel[0].get('object_id')
#                     siblings = [s for s in parent_to_subs.get(p_id, []) if s['id'] != target_stix_id]
#                     if siblings:
#                         hard_negative = f"{siblings[0]['name']}: {siblings[0].get('description', '')}"

#             if not hard_negative:
#                 tactics = target_obj.get('kill_chain_phases', [])
#                 if tactics:
#                     tactic_name = tactics[0]['phase_name']
#                     others = [t for t in all_techs if t['id'] != target_stix_id and 
#                               any(p['phase_name'] == tactic_name for p in t.get('kill_chain_phases', []))]
#                     if others:
#                         hard_negative = f"{others[0]['name']}: {others[0].get('description', '')}"

#             if hard_negative:
#                 train_samples.append(InputExample(texts=[anchor, positive, hard_negative]))

#     train_data, temp_data = train_test_split(train_samples, test_size=0.2, random_state=42)
#     val_data, test_data = train_test_split(temp_data, test_size=0.5, random_state=42)
#     return train_data, val_data, test_data


# #Lora config
# from peft import LoraConfig, get_peft_model
# lora_config = LoraConfig(
#     r=16, 
#     lora_alpha=32, 
#     target_modules=["q_proj", "v_proj"],
#     lora_dropout=0.05, 
#     bias="none"
# )

# args = SentenceTransformerTrainingArguments(
#     # Required parameter:
#     output_dir="models/qwen-finetune",
#     # Optional training parameters:
#     num_train_epochs=1,
#     per_device_train_batch_size=16,
#     per_device_eval_batch_size=16,
#     warmup_ratio=0.1,
#     fp16=True,  # Set to False if GPU can't handle FP16
#     bf16=False,  # Set to True if GPU supports BF16
#     batch_sampler=BatchSamplers.NO_DUPLICATES,  # MultipleNegativesRankingLoss benefits from no duplicates
#     # Optional tracking/debugging parameters:
#     eval_strategy="steps",
#     eval_steps=100,
#     save_strategy="steps",
#     save_steps=100,
#     save_total_limit=2,
#     logging_steps=100,
#     run_name="qwen-finetune",  # Used in W&B if `wandb` is installed
# )


# #Model
# model_id = 'Qwen/Qwen3-Embedding-0.6B'
# word_embedding_model = models.Transformer(model_id, max_seq_length=2048, model_args={"trust_remote_code": True})
# word_embedding_model.auto_model.gradient_checkpointing_enable()
# #lora
# word_embedding_model.auto_model = get_peft_model(word_embedding_model.auto_model, lora_config)
# pooling_model = models.Pooling(word_embedding_model.get_word_embedding_dimension(), pooling_mode='lasttoken')
# model = SentenceTransformer(modules=[word_embedding_model, pooling_model])

# def last_token_pool(last_hidden_states: Tensor,
#                  attention_mask: Tensor) -> Tensor:
#     left_padding = (attention_mask[:, -1].sum() == attention_mask.shape[0])
#     if left_padding:
#         return last_hidden_states[:, -1]
#     else:
#         sequence_lengths = attention_mask.sum(dim=1) - 1
#         batch_size = last_hidden_states.shape[0]
#         return last_hidden_states[torch.arange(batch_size, device=last_hidden_states.device), sequence_lengths]


# def get_detailed_instruct(task_description: str, query: str) -> str:
#     return f'Instruct: {task_description}\nQuery:{query}'

# # Training
# train_data, val_data, test_data = get_mitre_advanced_samples("enterprise-attack.json")
# train_dataloader = DataLoader(train_data, shuffle=True, batch_size=16) 

# #evaluator
# dev_evaluator = TripletEvaluator(
#     anchors=val_data["anchor"],
#     positives=val_data["positive"],
#     negatives=val_data["negative"],
#     name="all-nli-dev",
# )
# dev_evaluator(model)

# #MultipleNegativesRankingLoss
# train_loss = losses.MultipleNegativesRankingLoss(model)

# # model.fit(
# #     train_objectives=[(train_dataloader, train_loss)],
# #     epochs=3,
# #     warmup_steps=int(len(train_dataloader) * 0.1),
# #     optimizer_params={'lr': 2e-5},
# #     output_path="qwen3-mitre-v3-split",
# #     show_progress_bar=True,
# #     use_amp=True
# # )

# trainer = SentenceTransformerTrainer(
#     model=model,
#     args=args,
#     train_dataset=train_data,
#     eval_dataset=val_data,
#     loss=train_loss,
#     evaluator=dev_evaluator,
# )
# trainer.train()

# test_evaluator = TripletEvaluator(
#     anchors=test_data["anchor"],
#     positives=test_data["positive"],
#     negatives=test_data["negative"],
#     name="qwen-test",
# )
# test_evaluator(model)

# # 8. Save the trained model
# model.save_pretrained("models/qwen-finetune/final")
# #eval
# def evaluate_with_faiss(model, test_samples, mitre_data):
#     model.eval()
#     all_techs = mitre_data.get_techniques()

#     print("Đang tạo Embedding cho Database (Corpus)...")
#     corpus_texts = []
#     corpus_ids = []
#     for tech in all_techs:
#         t_ext_id = tech['external_references'][0]['external_id']
#         t_content = f"{tech['name']}: {tech.get('description', '')}"
#         corpus_texts.append(t_content)
#         corpus_ids.append(t_ext_id)
    
#     corpus_embeddings = model.encode(corpus_texts, convert_to_numpy=True, show_progress_bar=True)
    
#     # Faiss Index
#     dimension = corpus_embeddings.shape[1]
#     index = faiss.IndexFlatIP(dimension) 
#     faiss.normalize_L2(corpus_embeddings)
#     index.add(corpus_embeddings)
    
#     print(f" {len(test_samples)} mẫu test...")
#     query_texts = [sample.texts[0] for sample in test_samples]
#     ground_truth_ids = []
#     for sample in test_samples:
#         pos_text = sample.texts[1]
#         matched_id = None
#         for i, c_text in enumerate(corpus_texts):
#             if pos_text[:50] in c_text: 
#                 matched_id = corpus_ids[i]
#                 break
#         ground_truth_ids.append(matched_id)

#     query_embeddings = model.encode(query_texts, convert_to_numpy=True, show_progress_bar=True)
#     faiss.normalize_L2(query_embeddings)
    
#     # Top-K
#     top_k = 5
#     D, I = index.search(query_embeddings, top_k)
    
#     # 5.  Precision@k (Hit Rate@k)
#     precisions = {1: 0, 3: 0, 5: 0}
    
#     for i in range(len(query_texts)):
#         true_id = ground_truth_ids[i]
#         predicted_indices = I[i]
#         predicted_ids = [corpus_ids[idx] for idx in predicted_indices]
        
#         if true_id in predicted_ids[:1]:
#             precisions[1] += 1
#         if true_id in predicted_ids[:3]:
#             precisions[3] += 1
#         if true_id in predicted_ids[:5]:
#             precisions[5] += 1
            
#     num_queries = len(query_texts)
#     print("\n" + "="*30)
#     print("="*30)
#     for k in [1, 3, 5]:
#         print(f"P@{k}: {precisions[k]/num_queries:.4f}")
#     print("="*30)

# evaluate_with_faiss(model, test_data, mitre_attack_data)

# Requires transformers>=4.51.0
import stix2
from stix2 import MemoryStore
from stix2.base import _STIXBase
from stix2.properties import ReferenceProperty

def patch_clean(self, value, allow_custom=True):
    return str(value), True

ReferenceProperty.clean = patch_clean
stix2.properties._validate_id = lambda *args, **kwargs: None

import numpy as np
import torch
import torch.nn.functional as F
from torch.utils.data import DataLoader
from datasets import Dataset
from sentence_transformers import SentenceTransformer, InputExample, losses, models
from sentence_transformers.trainer import SentenceTransformerTrainer
from sentence_transformers.evaluation import InformationRetrievalEvaluator 
from sentence_transformers import (
    SentenceTransformer,
    SentenceTransformerTrainer,
    SentenceTransformerTrainingArguments,
    SentenceTransformerModelCardData,
)
from sentence_transformers.losses import MultipleNegativesRankingLoss
from sentence_transformers.training_args import BatchSamplers
from sentence_transformers.evaluation import TripletEvaluator

from torch import Tensor
from transformers import AutoTokenizer, AutoModel
import peft
import faiss
from sklearn.model_selection import train_test_split
from mitreattack.stix20 import MitreAttackData

mem_store = MemoryStore()
mem_store.load_from_file("enterprise-attack.json")
mitre_attack_data = MitreAttackData(src=mem_store)

def get_mitre_advanced_samples(filepath="enterprise-attack.json"):
    mitre_data = mitre_attack_data
    task_prefix = "Instruct: Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique.\nQuery: "
    
    all_techs = mitre_data.get_techniques()
    tech_map = {t['id']: t for t in all_techs}
    
    parent_to_subs = {}
    for t in all_techs:
        if t.get('x_mitre_is_subtechnique'):
            parent_rel = mitre_data.get_parent_technique_of_subtechnique(t['id'])
            if parent_rel:
                p_id = parent_rel[0].get('id') or parent_rel[0].get('object_id')
                parent_to_subs.setdefault(p_id, []).append(t)

    train_samples = []
    for tech in all_techs:
        tech_stix_id = tech['id']
        tech_ext_id = tech['external_references'][0]['external_id']
        procedures_rels = mitre_data.get_procedure_examples_by_technique(tech_stix_id)

        for proc in procedures_rels:
            anchor = task_prefix + proc['description']
            target_stix_id = proc['target_ref']
            target_obj = tech_map.get(target_stix_id)
            if not target_obj: continue

            positive = f"{target_obj['name']}: {target_obj.get('description', '')}"
            hard_negative = ""
            
            if target_obj.get('x_mitre_is_subtechnique'):
                parent_rel = mitre_data.get_parent_technique_of_subtechnique(target_stix_id)
                if parent_rel:
                    p_id = parent_rel[0].get('id') or parent_rel[0].get('object_id')
                    siblings = [s for s in parent_to_subs.get(p_id, []) if s['id'] != target_stix_id]
                    if siblings:
                        hard_negative = f"{siblings[0]['name']}: {siblings[0].get('description', '')}"

            if not hard_negative:
                tactics = target_obj.get('kill_chain_phases', [])
                if tactics:
                    tactic_name = tactics[0]['phase_name']
                    others = [t for t in all_techs if t['id'] != target_stix_id and 
                              any(p['phase_name'] == tactic_name for p in t.get('kill_chain_phases', []))]
                    if others:
                        hard_negative = f"{others[0]['name']}: {others[0].get('description', '')}"

            if hard_negative:
                # train_samples.append(InputExample(texts=[anchor, positive, hard_negative]))
                train_samples.append({
                    "anchor": anchor,
                    "positive": positive,
                    "negative": hard_negative
                })

    train_data, temp_data = train_test_split(train_samples, test_size=0.2, random_state=42)
    val_data, test_data = train_test_split(temp_data, test_size=0.5, random_state=42)
    train_data = Dataset.from_list(train_data)
    val_data = Dataset.from_list(val_data)
    test_data = Dataset.from_list(test_data)
    return train_data, val_data, test_data

from peft import LoraConfig, get_peft_model
lora_config = LoraConfig(
    r=16, 
    lora_alpha=32, 
    target_modules=["q_proj", "v_proj"],
    lora_dropout=0.05, 
    bias="none"
)

args = SentenceTransformerTrainingArguments(
    output_dir="models/qwen-finetune",
    num_train_epochs=1,
    per_device_train_batch_size=16,
    per_device_eval_batch_size=16,
    warmup_ratio=0.1,
    fp16=True,
    batch_sampler=BatchSamplers.NO_DUPLICATES,
    eval_strategy="steps",
    eval_steps=100,
    save_strategy="steps",
    save_steps=100,
    save_total_limit=2,
    logging_steps=100,
    run_name="qwen-finetune",
)

model_id = 'Qwen/Qwen3-Embedding-0.6B'
word_embedding_model = models.Transformer(model_id, max_seq_length=2048, model_args={"trust_remote_code": True})
word_embedding_model.auto_model.gradient_checkpointing_enable()
word_embedding_model.auto_model = get_peft_model(word_embedding_model.auto_model, lora_config)
pooling_model = models.Pooling(word_embedding_model.get_word_embedding_dimension(), pooling_mode='lasttoken')
model = SentenceTransformer(modules=[word_embedding_model, pooling_model])

train_data, val_data, test_data = get_mitre_advanced_samples("enterprise-attack.json")

def create_triplet_evaluator(dataset, name):
    # anchors = [sample.texts[0] for sample in data_list]
    # positives = [sample.texts[1] for sample in data_list]
    # negatives = [sample.texts[2] for sample in data_list]
    # return TripletEvaluator(anchors=anchors, positives=positives, negatives=negatives, name=name)
    return TripletEvaluator(
        anchors=dataset["anchor"],
        positives=dataset["positive"],
        negatives=dataset["negative"],
        name=name
    )
dev_evaluator = create_triplet_evaluator(val_data, "qwen-val")
train_loss = losses.MultipleNegativesRankingLoss(model)

trainer = SentenceTransformerTrainer(
    model=model,
    args=args,
    train_dataset=train_data,
    eval_dataset=val_data,
    loss=train_loss,
    evaluator=dev_evaluator,
)
trainer.train()

test_evaluator = create_triplet_evaluator(test_data, "qwen-test")
test_evaluator(model)

model.save_pretrained("models/qwen-finetune/final")

def evaluate_with_faiss(model, test_samples, mitre_data):
    model.eval()
    all_techs = mitre_data.get_techniques()

    print("Đang tạo Embedding cho Database (Corpus)...")
    corpus_texts = []
    corpus_ids = []
    for tech in all_techs:
        t_ext_id = tech['external_references'][0]['external_id']
        t_content = f"{tech['name']}: {tech.get('description', '')}"
        corpus_texts.append(t_content)
        corpus_ids.append(t_ext_id)
    
    corpus_embeddings = model.encode(corpus_texts, convert_to_numpy=True, show_progress_bar=True)
    
    dimension = corpus_embeddings.shape[1]
    index = faiss.IndexFlatIP(dimension) 
    faiss.normalize_L2(corpus_embeddings)
    index.add(corpus_embeddings)
    
    print(f"Đánh giá {len(test_samples)} mẫu test...")
    query_texts = [sample.texts[0] for sample in test_samples]
    ground_truth_ids = []
    for sample in test_samples:
        pos_text = sample.texts[1]
        matched_id = "UNKNOWN"
        for i, c_text in enumerate(corpus_texts):
            if pos_text[:50] in c_text: 
                matched_id = corpus_ids[i]
                break
        ground_truth_ids.append(matched_id)

    query_embeddings = model.encode(query_texts, convert_to_numpy=True, show_progress_bar=True)
    faiss.normalize_L2(query_embeddings)
    
    top_k = 5
    D, I = index.search(query_embeddings, top_k)
    
    precisions = {1: 0, 3: 0, 5: 0}
    for i in range(len(query_texts)):
        true_id = ground_truth_ids[i]
        predicted_ids = [corpus_ids[idx] for idx in I[i]]
        
        if true_id in predicted_ids[:1]:
            precisions[1] += 1
        if true_id in predicted_ids[:3]:
            precisions[3] += 1
        if true_id in predicted_ids[:5]:
            precisions[5] += 1
            
    num_queries = len(query_texts)
    print("\n" + "="*30)
    print("FAISS RETRIEVAL PRECISION")
    print("="*30)
    for k in [1, 3, 5]:
        print(f"P@{k}: {precisions[k]/num_queries:.4f}")
    print("="*30)

evaluate_with_faiss(model, test_data, mitre_attack_data)