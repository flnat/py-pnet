---
title: "GitHub restarts jobs that got no machine"
ticket: 3
status: done
interactive: false
review: "low"
baseline_revision: "aed3388"
---

# GitHub restarts jobs that got no machine: result

## Verification & AC Proof

`.github/workflows/restart-jobs.yml` came with pull request #41. Before the merge at 09:13:56, its script ran against a simulated GitHub with a clock of its own, which is not in the repository. It also ran for two old runs on GitHub, from a throwaway branch (run 52483293225). After the merge, the workflow started by itself for real runs. All times are of 2026-12-29 and in UTC.

| ID | Executed Test / Command | Observed Result |
|---|---|---|
| E05-REQ-11 | Simulated GitHub, 31 cases | Pass. A restart comes at least 10 minutes after the end of an attempt, and none after attempt 10. |
| E05-REQ-11 | Throwaway branch: an old run on `main` (run 52353433770) whose two macOS jobs had got no machine, with the normal pause of 10 minutes | The script started at 08:38:02 and restarted both jobs at 08:48:05. Both got a machine in attempt 2 and passed. |
| E05-REQ-11 | CI on `main` for #40 (run 52487102802): two macOS jobs got no machine, and the run ended at 09:17:39 | The workflow started by itself at 09:17:41 and restarted both jobs at 09:27:52. Both got a machine in attempt 2 and passed. |
| E05-REQ-11 | "Channels on macOS" of the open pull request #45 (run 52489903486): its job got no machine, and the run ended at 09:35:01 | The workflow started at 09:35:03 and restarted the job at 09:45:31. The job got a machine at 09:50:36 and passed at 09:52:35. |
| E05-REQ-11 | Release run of 1.0.0-beta.1 (run 52568711080): its macOS job got no machine in attempts 1 to 3, which ended at 17:09:41, 17:34:58 and 18:01:01 | The workflow started at 17:09:43 and restarted the job at 17:19:54, 17:45:57 and 18:11:59. In attempt 4 the job got a machine at 18:22:05 and passed. Then the package was published. |
| E05-REQ-12 | Simulated GitHub, and the rule applied to all 85 unsuccessful jobs from 2026-12-28 09:43 to 2026-12-29 08:11 | It picks exactly the 58 jobs that got no machine, and none of the others, which failed or were cancelled |
| E05-REQ-12 | Runs that ended successfully after the merge | The workflow starts and skips its job |
| E05-REQ-13 | Simulated GitHub, with a newer commit, a newer run or a closed pull request, before and during the pause | No restart |
| E05-REQ-13 | Throwaway branch: an old run of a closed pull request (run 52280681595), with a pause of 1 minute | No restart |
| E05-REQ-14 | `actionlint` with `shellcheck`, `zizmor`, and a review | No finding except the warning about the trigger `workflow_run`. The workflow uses no action and checks out nothing. The file has `permissions: {}`, and the job has `actions: write`, `checks: read` and `pull-requests: read`. So `actions: write` is its only right to change something. |

13 deliberate mistakes in the script, such as no pause or no check for a newer commit, each made at least one simulated case fail.

## Rulings

- Ruling: one job looks after all attempts of a run - GitHub's documentation doesn't say whether a restart by a workflow starts `workflow_run` again, and the count of attempts and the pauses stay in one place - the job runs for up to 350 minutes.
- Ruling: the script reads GitHub's note about the missing machine, and not only that a job has no steps - a job that a person or a newer push cancelled has no steps either - if GitHub changes the text, nothing restarts.
- Ruling: next to a job that really failed, only one job without a machine restarts - GitHub copies the others into the next attempt without their note - the run is red anyway.

## Findings

- GitHub copies a job that passed into every later attempt, with a new ID. A count of jobs has to leave out these copies.
- A restart by the workflow starts `workflow_run` again when the attempt ends. The run 52493354067 waited behind the first one and then skipped its job, because attempt 2 had passed.
- GitHub doesn't start `workflow_run` for runs whose first attempt `github-actions[bot]` caused, also after the maintainer approved them. GitHub's documentation says that events of the `GITHUB_TOKEN` start no other workflow, but not that this still holds after the approval. None of 18 finished attempts of such runs started it, 3 of them with jobs, but all 75 attempts of the maintainer's runs did. It affects only the release pull request, where "Channels on macOS" isn't a required check.

## Not verified

- Nothing is left.

## Review

Level: low, one inline pass by the author. An independent reviewer then checked the pull request. The retry after a failed restart, the fewer requests to GitHub and the way to stop an upload come from that review.
