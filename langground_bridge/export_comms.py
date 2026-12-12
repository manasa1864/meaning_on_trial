"""Export communication vectors from a trained LangGround checkpoint.

Run this INSIDE your LangGround fork, from ic3net-env/scripts/ (the same
place as evaluate_comm.py), with the same arguments you would pass to
evaluate_comm.py, plus --out:

    cp export_comms.py <fork>/ic3net-env/scripts/
    cd <fork>/ic3net-env/scripts
    python export_comms.py --env_name predator_prey --nagents 3 --dim 5 --max_steps 20 \\
        --vision 0 --hid_size 256 --comm_dim 256 --ic3net --recurrent \\
        --load <your trained models dir> --exp_name <exp> --seed <seed> \\
        --episodes 50 --out comms.npz

The model-loading and environment setup below follow evaluate_comm.py from
https://github.com/romanlee6/langground (Li et al., NeurIPS 2024), via the
fork https://github.com/manasa1864/langground. It needs that repo's
environment (torch, gym==0.21, ic3net-envs).

NOT TESTED in the environment that produced this package (no torch, no
trained checkpoint there). Check the first run's printed counts.

Output npz:
    vectors: float64 [N, comm_dim]  one row per (comm vector, state) occurrence
    locs:    int     [N, 6]         (predator_y, predator_x, prey_observed, prey_y, prey_x, action)
"""
import os
import sys

os.environ["OMP_NUM_THREADS"] = "1"
sys.path.insert(1, "../../")

import numpy as np
import torch

import data
from action_utils import parse_action_args
from args import get_args
from comm import CommNetMLP
from evaluator import Evaluator
from models import *  # noqa: F401,F403  (MLP, RNN, Random as in evaluate_comm.py)
from utils import *   # noqa: F401,F403  (init_args_for_env, display_models)

torch.set_default_tensor_type("torch.DoubleTensor")

parser = get_args()
init_args_for_env(parser)
parser.add_argument("--out", default="comms.npz")
parser.add_argument("--episodes", type=int, default=50)
args = parser.parse_args()

if args.ic3net:
    args.commnet, args.hard_attn, args.mean_ratio = 1, 1, 0
args.nfriendly = args.nagents
env = data.init(args.env_name, args, False)
args.num_inputs = env.observation_dim
args.num_actions = env.num_actions
if not isinstance(args.num_actions, (list, tuple)):
    args.num_actions = [args.num_actions]
args.dim_actions = env.dim_actions
if args.hard_attn and args.commnet:
    args.num_actions = [*args.num_actions, 2]
    args.dim_actions = env.dim_actions + 1
if args.commnet and (args.recurrent or args.rnn_type == "LSTM"):
    args.recurrent, args.rnn_type = True, "LSTM"
for flag in ("comm_action_zero", "comm_action_one"):
    if not hasattr(args, flag):
        setattr(args, flag, False)
parse_action_args(args)
torch.manual_seed(args.seed)

policy_net = CommNetMLP(args, args.num_inputs, train_mode=False)
load_path = os.path.join(args.load, args.env_name, args.exp_name, "seed" + str(args.seed), "models")
if "model.pt" in os.listdir(load_path):
    model_path = os.path.join(load_path, "model.pt")
else:
    model_path = os.path.join(load_path, f"{sorted(int(f.split('.pt')[0]) for f in os.listdir(load_path))[-1]}.pt")
policy_net.load_state_dict(torch.load(model_path)["policy_net"])
policy_net.eval()
print("loaded", model_path)

evaluator = Evaluator(args, policy_net, data.init(args.env_name, args))
vectors, locs = [], []
for _ in range(args.episodes):
    _, _, _, comms_to_loc, comms_to_act, comms_to_full, _ = evaluator.run_episode()
    for k, predator_locs in comms_to_full.items():
        for val, prey_loc, action in zip(predator_locs, comms_to_loc[k], comms_to_act[k]):
            seen = abs(val[0] - prey_loc[0]) <= args.vision and abs(val[1] - prey_loc[1]) <= args.vision
            vectors.append(np.asarray(k, dtype=np.float64))
            locs.append([val[0], val[1], int(seen), prey_loc[0], prey_loc[1], int(action)])

np.savez(args.out, vectors=np.stack(vectors), locs=np.asarray(locs, dtype=np.int64))
print(f"saved {len(vectors)} comm vectors -> {args.out}")
