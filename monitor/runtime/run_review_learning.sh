#!/bin/sh
# Scheduled shadow training from human feedback. Never replaces the live model.
umask 077
cd /home/monitor/tlcn/runtime || exit 1
mkdir -p learning
/home/monitor/tlcn/.venv/bin/python review_learning.py --train-if-ready >> learning/training.log 2>&1
