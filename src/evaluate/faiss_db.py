import faiss
from faiss import write_index, read_index
from preprocess.load_mitre import mitre_data
import os
import pickle

#using all mitre dataset
def build_faiss_index(model, index_path="mitre_faiss.index", meta_path="metadata.pkl"):
    if os.path.exists(index_path) and os.path.exists(meta_path):
        index = faiss.read_index(index_path)
        with open(meta_path, "rb") as f:
            corpus_meta = pickle.load(f)
        return index, corpus_meta

    mitre_attack_data = mitre_data()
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
    save_faiss_db(index, corpus_meta, index_path, meta_path)
    return index, corpus_meta

def save_faiss_db(index, corpus_meta, index_path="mitre_faiss.index", meta_path="metadata.pkl"):
    faiss.write_index(index, index_path)
    with open(meta_path, "wb") as f:
        pickle.dump(corpus_meta, f)

#using only train_dataset
def build_index_from_train_val(model, train_dataset, val_dataset, index_path="train_val_mitre_faiss.index", meta_path="train_val_metadata.pkl", use_emb_procedures:bool=True):

    if os.path.exists(index_path) and os.path.exists(meta_path):
        index = faiss.read_index(index_path)
        with open(meta_path, "rb") as f:
            corpus_meta = pickle.load(f)
        return index, corpus_meta

    unique_corpus = {}
    
    #train sample
    for sample in train_dataset:
        text = sample['positive']
        label = sample['label']
        if text not in unique_corpus:
            unique_corpus[text] = label
    
        if use_emb_procedures:
            text = sample['anchor']
            label = sample['label']
            if text not in unique_corpus:
                unique_corpus[text] = label

    #val samples
    for sample in val_dataset:
        text = sample['positive']
        label = sample['label']
        if text not in unique_corpus:
            unique_corpus[text] = label
    
        if use_emb_procedures:
            text = sample['anchor']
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
    corpus_meta = [{"id": label, "text": text} for text, label in unique_corpus.items()]
    save_faiss_db(index, corpus_meta, index_path, meta_path)
    return index, corpus_meta

