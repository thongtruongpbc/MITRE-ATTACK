cd /home/cds/VARDiff/MITRE/src
export PYTHONPATH=$PYTHONPATH:$(pwd)/reranker_training
python -m reranker_training.qwen_reranker