import faiss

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
