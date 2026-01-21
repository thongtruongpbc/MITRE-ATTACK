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
from preprocess.data_split import get_mitre_advanced_samples
from callbacks import MemoryGuardCallback

def init_qwen(model_id:str="Qwen/Qwen3-Embedding-0.6B",
              lora:bool=True,
              max_seq_length:int=2048,
              gradient_checkpoint:bool=True,
              pooling_mode:str="lasttoken"):
    
    word_model = models.Transformer(
        model_name_or_path=model_id,
        max_seq_length=max_seq_length,
        model_args={"trust_remote_code": True},
    )
    
    if gradient_checkpoint:
        word_model.auto_model.gradient_checkpointing_enable()

    if lora:
        lora_config = LoraConfig(
            r=16,
            lora_alpha=32,
            target_modules=["q_proj", "v_proj"],
            lora_dropout=0.05,
            bias="none",
        )
        word_model.auto_model = get_peft_model(word_model.auto_model, lora_config)

    pooling = models.Pooling(
        word_model.get_word_embedding_dimension(),
        pooling_mode=pooling_mode,
    )

    model = SentenceTransformer(modules=[word_model, pooling])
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


def eval(val_data:Dataset):
    # Eval with multi negative
    all_anchors = []
    all_positives = []
    all_negatives = []
    
    for sample in val_data:
        for i in range(1, 4):
            col_name = f"negative_{i}"
            if col_name in sample and sample[col_name]:
                all_anchors.append(sample["anchor"])
                all_positives.append(sample["positive"])
                all_negatives.append(sample[col_name])

    # evaluator = TripletEvaluator(
    #     anchors=val_data["anchor"],
    #     positives=val_data["positive"],
    #     negatives=val_data["negative"],
    #     name="mitre-val",
    # )

    evaluator = TripletEvaluator(
        anchors=all_anchors,
        positives=all_positives,
        negatives=all_negatives,
        name="mitre-val",
    )
    return evaluator

def train(save_path:str):

    #prepare data
    train_data, val_data, test_data = get_mitre_advanced_samples()
    train_data = train_data.remove_columns(["label"])
    val_data = val_data.remove_columns(["label"])

    #init
    model = init_qwen()
    args = init_args()
    eval_function = eval(val_data = val_data)

    #trainer
    trainer = SentenceTransformerTrainer(
        model=model,
        args=args,
        train_dataset=train_data,
        eval_dataset=val_data,
        loss=losses.MultipleNegativesRankingLoss(model),
        evaluator=eval_function,
        callbacks=[MemoryGuardCallback()]
    )

    trainer.train()

    peft_model = model[0].auto_model
    merged_model = peft_model.merge_and_unload()
    model[0].auto_model = merged_model
    model.save(save_path)
    model.eval()

    return model
