from qwen_reranker import train

def main(save_path:str = '../../models/qwen-finetune/qwen-reranker-20-1'):
  model = train(save_path)

if __name__ == "__main__":
    main()
