# configuration_mdy_red.py
from transformers import PretrainedConfig

class MdyRedConfig(PretrainedConfig):
    model_type = "mdy_red"

    def __init__(
        self,
        pickle_filename="model.pkl",
        pickle_map_location="cpu",
        expect_state_dict=False,
        **kwargs
    ):
        super().__init__(**kwargs)
        self.pickle_filename = pickle_filename
        self.pickle_map_location = pickle_map_location
        self.expect_state_dict = expect_state_dict
