# modeling_mdy_red.py
import pickle
import torch.nn as nn
from transformers import PreTrainedModel
from .configuration_mdy_red import MdyRedConfig
from huggingface_hub import hf_hub_download

class MdyRedPickleModel(PreTrainedModel):
    """
    Minimal wrapper that ONLY:
      - downloads the pickle from the repo, and
      - returns it if it is an nn.Module.

    No state_dict support, no heuristics, no extra logic.
    """
    config_class = MdyRedConfig
    base_model_prefix = "mdy_red"

    def __init__(self, config: MdyRedConfig):
        # Keep the base class happy; this instance is never really used.
        super().__init__(config)

    @classmethod
    def from_pretrained(
        cls,
        pretrained_model_name_or_path,
        *model_args,
        config=None,
        cache_dir=None,
        force_download=False,
        resume_download=False,
        proxies=None,
        local_files_only=False,
        use_auth_token=None,
        revision=None,
        mirror=None,
        **kwargs
    ):
        # Acquire config (enables dynamic import via trust_remote_code)
        from transformers import AutoConfig
        if config is None:
            config = AutoConfig.from_pretrained(
                pretrained_model_name_or_path,
                cache_dir=cache_dir,
                force_download=force_download,
                resume_download=resume_download,
                proxies=proxies,
                local_files_only=local_files_only,
                use_auth_token=use_auth_token,
                revision=revision,
                trust_remote_code=True,
            )
        if not isinstance(config, MdyRedConfig):
            raise ValueError("Expected MdyRedConfig for MdyRedPickleModel.")

        # Download the pickle artifact
        filename = getattr(config, "pickle_filename", "model.pkl")
        local_path = hf_hub_download(
            repo_id=pretrained_model_name_or_path if isinstance(pretrained_model_name_or_path, str) else None,
            filename=filename,
            revision=revision,
            cache_dir=cache_dir,
            local_files_only=local_files_only,
            force_download=force_download,
            resume_download=resume_download,
            use_auth_token=use_auth_token,
            proxies=proxies,
        )

        # Unpickle (WARNING: only load artifacts you trust)
        with open(local_path, "rb") as f:
            obj = pickle.load(f)

        # Require a full nn.Module; anything else is rejected
        if not isinstance(obj, nn.Module):
            raise TypeError(
                f"Pickle must contain a torch.nn.Module. Got {type(obj).__name__}. "
                f"This minimal loader does not support state_dicts or nested payloads."
            )

        # Attach HF config for compatibility and return
        setattr(obj, "config", config)
        obj.eval()
        return obj
