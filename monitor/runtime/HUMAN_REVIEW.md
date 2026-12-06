# Human review and feedback learning

The AI page shows three separate stages for each flagged log window:

1. **Machine:** the original majority and combined-score flags. These never
   change when someone reviews a window.
2. **AI:** an on-demand DeepSeek assessment, stored as a verdict after the
   administrator clicks Analyze with AI. It is not a ground-truth label.
3. **Human:** an administrator's conclusion (Needs response, Routine activity,
   or Undetermined), an explicit rating of the machine flag and AI assessment,
   their name, reason, and time. Every revision adds a new row; previous reviews
   remain available in the history.

Info windows do not need human review. All feedback is stored in
`live/human_reviews.sqlite` with mode `0600`; the detector's scored records,
original logs, and existing ground-truth labels are untouched. The reviewer
name is typed into the form and is **not authenticated identity**; the current
AI page is reachable only through the monitor's loopback interface. Add real
sign-in before exposing it on a network.

## Operational disposition after review

The overview has **Needs attention** and **Reviewed routine** views. A flagged
window stays in Needs attention until the latest human review concludes
`routine`. An AI verdict of likely routine does not move it. The reviewer must
inspect the source logs, record a reason, and submit the conclusion. The window
then appears under Reviewed routine; its original machine flag is still shown
on the detail page. A later human review of `actionable` or `uncertain` returns
it to Needs attention, while the earlier reviews remain in the audit history.

Reviewed routine is an operational disposition for a flagged alert, not a
ground-truth `Normal` label. Do not automatically add these windows to the
normal baseline, the 5,000-window target, or train/validation/test datasets.
If a window is needed for a labeled dataset, adjudicate it under that dataset's
separate labeling and split rules first. This separation prevents the detector's
own flagged selections and their subsequent reviews from contaminating its
evaluation.

## Learning policy

Human feedback on flagged windows can teach a **triage model** to rank whether
a flagged alert needs a response. It cannot measure or learn missed attacks in
Info windows, because those windows are not reviewed. The base anomaly
detector, alert levels, and notification channels remain unchanged.

`review_learning.py` reads only the latest human conclusion for each window,
excludes Undetermined conclusions, reviews from other base-model versions,
windows with incomplete source logs, and overlapping windows on the same host.
The first 70% of eligible windows train a class-balanced logistic regression;
the last 30% form a chronological held-out check. Training waits until **each
class has at least 10 training and 5 held-out windows**. A candidate is saved
under `learning/candidates/` with its review IDs, model version, feature names,
and held-out metrics. No raw logs, IPs, credentials, or reviewer names are put
in the candidate artifact. It never replaces the active detector automatically.
Repeated daily runs skip unchanged review datasets.

Run manually:

```sh
cd ~/tlcn/runtime
../.venv/bin/python review_learning.py
../.venv/bin/python review_learning.py --train-if-ready
```

The monitor user can schedule `run_review_learning.sh` at 03:17 local time with
`flock`. The generated `learning/` directory is excluded from the repository.
Human ratings of AI accuracy are retained for audit; this workflow does not
fine-tune DeepSeek.
