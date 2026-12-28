"""Standalone CPU trainer with no dependency on the workspace tool."""

import argparse
import os

import torch
from torch.utils.data import DataLoader, Dataset


class Samples(Dataset):
    def __init__(self, path):
        self.path = path
        self.values = None

    def __len__(self):
        return 128

    def __getitem__(self, index):
        if self.values is None:
            self.values = torch.from_file(self.path, shared=False, size=len(self))
        return self.values[index], os.getpid()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--save", required=True)
    parser.add_argument("--resume")
    parser.add_argument("--epochs", type=int, required=True)
    args = parser.parse_args()
    torch.set_num_threads(1)
    torch.manual_seed(5)
    model = torch.nn.Linear(1, 1)
    optimizer = torch.optim.SGD(model.parameters(), lr=0.02, momentum=0.9)
    start = 0
    if args.resume:
        state = torch.load(args.resume, weights_only=True, mmap=True)
        model.load_state_dict(state["model"])
        optimizer.load_state_dict(state["optimizer"])
        start = state["epoch"]
    for epoch in range(start, start + args.epochs):
        readers = set()
        count = 0
        batches = DataLoader(Samples(args.input), batch_size=16, num_workers=2,
                             multiprocessing_context="spawn")
        for values, pids in batches:
            readers.update(pids.tolist())
            count += len(values)
            x = values.reshape(-1, 1)
            loss = (model(x) - (2 * x + 1)).square().mean()
            optimizer.zero_grad()
            loss.backward()
            optimizer.step()
        assert len(readers) == 2 and os.getpid() not in readers and count == 128
        torch.save({"model": model.state_dict(), "optimizer": optimizer.state_dict(),
                    "epoch": epoch + 1, "readers": len(readers), "count": count}, args.save)


if __name__ == "__main__":
    main()
