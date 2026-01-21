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
from sentence_transformers import CrossEncoder
from sentence_transformers.trainer import SentenceTransformerTrainer
from sentence_transformers.training_args import SentenceTransformerTrainingArguments, BatchSamplers
from sentence_transformers.evaluation import TripletEvaluator
from transformers import Trainer, TrainingArguments, DataCollatorWithPadding
from peft import (LoraConfig, PeftModel, get_peft_model,
                  prepare_model_for_kbit_training)
from preprocess.data_split import get_mitre_advanced_samples
from callbacks import MemoryGuardCallback

def init_qwen(model_id:str="Qwen/Qwen3-Reranker-0.6B",
              lora:bool=True,
              max_seq_length:int=1024,
              gradient_checkpoint:bool=True,
              pooling_mode:str="lasttoken"):
    
    model = CrossEncoder(
        model_id, 
        num_labels=1,
        max_length=max_seq_length,
        trust_remote_code = True
    )

    if lora:
        lora_config = LoraConfig(
            r=16,
            lora_alpha=32,
            target_modules=["q_proj", "v_proj"],
            lora_dropout=0.05,
            bias="none",
            task_type="SEQ_CLS"
        )
        model.model = get_peft_model(model.model, lora_config)
    
    return model

def init_args(output_dir:str="../../models/qwen-finetune", num_train_epochs:int=3):
    args = SentenceTransformerTrainingArguments(
        output_dir=output_dir,
        num_train_epochs=num_train_epochs,
        per_device_train_batch_size=16,
        per_device_eval_batch_size=16,
        fp16=True,
        warmup_ratio=0.1,
        batch_sampler=BatchSamplers.NO_DUPLICATES,
        eval_strategy="steps",
        eval_steps=500,
        save_strategy="steps",
        save_steps=500,
        logging_steps=50,
        save_total_limit=2,
        metric_for_best_model='eval_mitre-val_cosine_accuracy',
        debug="underflow_overflow"
    )
    
    return args


from sentence_transformers.evaluation import BinaryClassificationEvaluator

def eval_reranker(val_data: Dataset):
    sentences1 = []
    sentences2 = []
    labels = []

    for sample in val_data:
        # negative pair
        sentences1.append(sample["anchor"])
        sentences2.append(sample["positive"])
        labels.append(1)
        
        # positive pair
        for i in range(1, 4):
            neg_key = f"negative_{i}"
            if neg_key in sample and sample[neg_key]:
                sentences1.append(sample["anchor"])
                sentences2.append(sample[neg_key])
                labels.append(0)

    evaluator = BinaryClassificationEvaluator(
        sentence1=sentences1,
        sentence2=sentences2,
        labels=labels,
        name="mitre-reranker-val"
    )
    return evaluator

from sentence_transformers.evaluation import RerankingEvaluator
from sentence_transformers import CrossEncoder

import torch
import os
from datasets import Dataset
from transformers import (
    AutoTokenizer, 
    AutoModelForCausalLM, 
    Trainer, 
    TrainingArguments, 
    DataCollatorForSeq2Seq
)
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from preprocess.data_split import get_mitre_advanced_samples


PREFIX = "<|im_start|>system\nJudge whether the Document meets the requirements based on the Query and the Instruct provided. Note that the answer can only be \"yes\" or \"no\".<|im_end|>\n<|im_start|>user\n"
SUFFIX = "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"
TASK_INSTRUCTION = 'Given a cybersecurity incident description, retrieve the relevant MITRE ATT&CK technique and subtechnique.'

def format_instruction(query, doc):
    return "<Instruct>: {task}\n<Query>: {query}\n<Document>: {doc}".format(
        task=TASK_INSTRUCTION, query=query, doc=doc
    )

def train_reranker(save_path: str):
    model_id = "Qwen/Qwen3-Reranker-0.6B"
    max_length = 1024  

    tokenizer = AutoTokenizer.from_pretrained(model_id, padding_side='right')
    tokenizer.pad_token = tokenizer.eos_token
    
    model = AutoModelForCausalLM.from_pretrained(
        model_id,
        torch_dtype=torch.float16,
        device_map="auto",
        trust_remote_code=True
    )

    lora_config = LoraConfig(
        r=16,
        lora_alpha=32,
        target_modules=["q_proj", "v_proj", "k_proj", "o_proj"],
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM"
    )
    model = get_peft_model(model, lora_config)
    model.enable_input_require_grads()
    model.print_trainable_parameters()

    train_data_raw, val_data_raw, _ = get_mitre_advanced_samples()
    
    YES_TOKEN_ID = tokenizer.convert_tokens_to_ids("yes")
    NO_TOKEN_ID = tokenizer.convert_tokens_to_ids("no")

    def transform_and_tokenize(batch):
        all_input_ids = []
        all_labels = []
        
        for i in range(len(batch['anchor'])):
            samples = [(batch['positive'][i], "yes")]
            for j in range(1, 4):
                neg_key = f"negative_{j}"
                if neg_key in batch and batch[neg_key][i]:
                    samples.append((batch[neg_key][i], "no"))

            for doc_text, target in samples:
                prompt = PREFIX + format_instruction(batch['anchor'][i], doc_text) + SUFFIX
                full_text = prompt + target
                
                tokenized_full = tokenizer(full_text, truncation=True, max_length=max_length)
                tokenized_prompt = tokenizer(prompt, truncation=True, max_length=max_length)
                
                input_ids = tokenized_full["input_ids"]
                prompt_len = len(tokenized_prompt["input_ids"])
                
                labels = [-100] * len(input_ids)
                labels[prompt_len-1:] = input_ids[prompt_len-1:] 
                
                all_input_ids.append(input_ids)
                all_labels.append(labels)
        
        return {"input_ids": all_input_ids, "labels": all_labels}

    train_dataset = train_data_raw.map(
        transform_and_tokenize, 
        batched=True, 
        remove_columns=train_data_raw.column_names
    )

    training_args = TrainingArguments(
        output_dir=save_path,
        num_train_epochs=3,
        per_device_train_batch_size=4, 
        gradient_accumulation_steps=4,
        learning_rate=1e-4,
        fp16=True,
        logging_steps=10,
        warmup_steps=100,
        gradient_checkpointing=True
    )
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_dataset,
        data_collator=DataCollatorForSeq2Seq(tokenizer, padding=True)
    )

    trainer.train()

    merged_model = model.merge_and_unload()
    merged_model.save_pretrained(save_path)
    tokenizer.save_pretrained(save_path)
    
    print(f"Model saved to {save_path}")

if __name__ == "__main__":
    train_reranker("./qwen3-mitre-reranker")