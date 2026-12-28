import sys

import torch

one, resumed, direct = [torch.load(p, weights_only=True, mmap=True) for p in sys.argv[1:]]
assert one["epoch"] == 1 and resumed["epoch"] == direct["epoch"] == 2
for state in (one, resumed, direct):
    assert state["readers"] == 2 and state["count"] == 128
    assert torch.isfinite(state["model"]["weight"]).all()
assert not torch.equal(one["model"]["weight"], resumed["model"]["weight"])
torch.testing.assert_close(resumed, direct, rtol=0, atol=0)
print(f"torch={torch.__version__} mmap=ok readers=2 samples=128 "
      "epochs=2 model_and_optimizer=identical")
