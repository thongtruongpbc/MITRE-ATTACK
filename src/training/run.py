from qwen_finetune_no_id import train

def main(save_path:str = '../../models/qwen-finetune-16-1-2026-add_platforms'):
  model = train(save_path)

if __name__ == "__main__":
    main()
