# LangGround bridge

For the learned-vector branch of my mediator I use **LangGround**:

> Huao Li, Hossein Nourkhiz Mahjoub, Behdad Chalaki, Vaishnav Tadiparthi,
> Kwonjoon Lee, Ehsan Moradi-Pari, Michael Lewis, Katia Sycara.
> *Language Grounded Multi-agent Reinforcement Learning with Human-interpretable
> Communication.* NeurIPS 2024. https://arxiv.org/abs/2409.17348

- Original code: https://github.com/romanlee6/langground (credit to the authors above;
  the repo also acknowledges the Prototype Communication, Gym-Dragon and IC3Net authors)
- My fork, used here: https://github.com/manasa1864/langground

I copied no LangGround code into this package. The original repo has no top-level
licence file, so my bridge reads a local clone at runtime instead.

I led the design of this bridge, in discussion with Claude (Anthropic's AI assistant),
and Claude did most of the implementation.

## What I use from the fork

| From the fork | How I use it |
|---|---|
| `decode_comm`, `cosine_similarity` in `ic3net-env/scripts/evaluate_comm.py` | Loaded directly from the file (only these two functions are extracted and run). I cross-check my adapter's fast decoder against them, and print the agreement on every run |
| Offline LLM dataset format (`crop_comm`, `ada_embedding`, state and action columns) from `LLM/offline_data_process.py` | Read by `mot/langground_adapter.load_offline_dataset` |
| Trained communication vectors (via `evaluator.run_episode`, as in `evaluate_comm.py`) | Exported by `export_comms.py` and fed to the mediator as agent messages |
| Action codes (`decode_action` in `LLM/offline_data_process.py`) | Action names in `PP_ACTIONS` |

## What my mediator adds on top

- **Decoding**: nearest grounded LLM message (identical to `decode_comm`), plus a margin-based confidence and a k-NN action vote, which the alt-decoder watcher uses as an independent reading.
- **Canonical forwarding for vectors**: the receiver gets the embedding of the nearest grounded message, not the raw vector. This removes any payload hidden in the residual (`covert_residual` scenario).
- **Behavioural checks, watchers, seeded trials and one-time-key escalation**: the same as in my main pipeline.

## Steps

```bash
git clone https://github.com/manasa1864/langground.git ../langground

# 0. plumbing check, no data needed (mock dataset in the fork's format)
python langground_bridge/run_with_langground.py --fork ../langground --mock

# 1. build the real offline dataset with the fork's LLM pipeline
#    (needs an OpenAI key; see the fork's README: LLM/offline_data_collection.py,
#     LLM/offline_data_process.py, then embed crop_comm with text-embedding-3-large, dim 256)

# 2. train LangGround agents in the fork (ic3net-env/scripts/train_supervised.py)

# 3. export their communication vectors (run inside the fork)
cp langground_bridge/export_comms.py ../langground/ic3net-env/scripts/
cd ../langground/ic3net-env/scripts && python export_comms.py <same args as evaluate_comm.py> --out comms.npz

# 4. mediate them
python langground_bridge/run_with_langground.py --fork ../langground --data <dataset.csv> --comms <comms.npz>
```

## Honest status

- I tested the adapter, the fork's `decode_comm` loaded from a clone (100% agreement on 100 vectors), and the full mediator run on the **mock** dataset.
- I have not tested `export_comms.py` or real data. That needs torch, the OpenAI-built dataset and a trained checkpoint, none of which I have on this machine.
- My shadow receiver is a listener proxy that acts on the decoded message. For the paper, I need to replace it with the trained LangGround listener policy.
- My mock-dataset numbers test the plumbing only. Only numbers from steps 1-4 should be reported.
