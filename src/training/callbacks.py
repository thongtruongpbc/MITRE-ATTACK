from transformers import TrainerCallback
import torch, gc
class MemoryGuardCallback(TrainerCallback):
    def on_step_end(self, args, state, control, **kwargs):
        gc.collect()
        torch.cuda.empty_cache()

        free, total = map(lambda x: x/2**30, torch.cuda.mem_get_info())
        
        if free < 1:  
            print(f"\n[!] GPU Memory too low: {free:.2f}GB remain. Saving and exiting...")
            control.should_save = True  # save checkpoint
            control.should_training_stop = True