---
title: "GitHub restarts jobs that got no machine"
ticket: 3
status: built
interactive: false
review: "low"
baseline_revision: "aed3388"
---

# GitHub restarts jobs that got no machine: result

## Verification & AC Proof

`.github/workflows/restart-jobs.yml` came with pull request #41. Before the merge, its script ran against a simulated GitHub with a clock of its own, which is not in the repository. After the merge, the real runs of 2026-12-29 showed how it works on GitHub. All times are UTC.

| ID | Executed Test / Command | Observed Result |
|---|---|---|
| E05-REQ-11 | Simulated GitHub, 31 cases | Pass. A restart comes at least 10 minutes after the end of an attempt, and none after attempt 10. |
| E05-REQ-11 | CI on `main` for #40 (run 52487102802): two macOS jobs got no machine, and the run ended at 09:17:39 | The workflow started by itself at 09:17:41 and restarted both jobs at 09:27:53. Both got a machine in attempt 2 and passed. |
| E05-REQ-11 | "Channels on macOS" of the open pull request #45 (run 52489903486): its job got no machine, and the run ended at 09:35:01 | The workflow started at 09:35:03 and restarted the job at 09:45:31 |
| E05-REQ-12 | Simulated GitHub, and the rule applied to all recorded runs | It picks exactly the 58 jobs that got no machine, and none of the others that never started or failed |
| E05-REQ-12 | Runs that ended successfully after the merge | The workflow starts and skips its job |
| E05-REQ-13 | Simulated GitHub, with a newer commit, a newer run or a closed pull request, before and during the pause | No restart |
| E05-REQ-13 | An older run of a closed pull request (run 52280681595), on a throwaway branch | No restart |
| E05-REQ-14 | `actionlint` with `shellcheck`, `zizmor`, and a review | No finding except the warning about the trigger `workflow_run`. The workflow uses no action and checks out nothing. |

13 deliberate mistakes in the script, such as no pause or no check for a newer commit, each made at least one simulated case fail.

## Rulings

- Ruling: one job looks after all attempts of a run - GitHub's documentation doesn't say whether a restart by a workflow starts `workflow_run` again, and the count of attempts and the pauses stay in one place - the job runs for up to 350 minutes.
- Ruling: the script reads GitHub's note about the missing machine, and not only that a job has no steps - a job that a person or a newer push cancelled has no steps either - if GitHub changes the text, nothing restarts.
- Ruling: next to a job that really failed, only one job without a machine restarts - GitHub copies the others into the next attempt without their note - the run is red anyway.

## Findings

- GitHub copies a job that passed into every later attempt, with a new ID. A count of jobs has to leave out these copies.
- A restart by the workflow starts `workflow_run` again when the attempt ends. The run 52493354067 waited behind the first one and then skipped its job, because attempt 2 had passed.

## Not verified

- A restart of a Release run. It has not lost a job since the merge.

## Review

Level: low, one inline pass by the author. An independent reviewer then checked the pull request. The retry after a failed restart, the fewer requests to GitHub and the way to stop an upload come from that review.
