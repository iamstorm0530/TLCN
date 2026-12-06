# Email and voice alerts

The notifier reads new scored windows from `live/events.sqlite`. It does not
modify detector results or source logs. The first start records the current
database tail, so older alerts never trigger outbound messages.

## What is sent

- Any new **Warning** (one model flag) or **High priority** (both flags) window
  can generate an email. The email
  identifies the priority, host, observed pattern, source IP if present,
  account if present, log count, UTC window, and a local review link.
- A **High priority** window also places a Twilio voice call. The short call
  only reminds the administrator to check the dashboard; it does not claim an
  attack. It uses a Vietnamese Google Standard text-to-speech voice.
- Duplicate email signals for the same host, level, pattern, IP, and account
  are suppressed for 10 minutes. Voice calls for the same signal are also
  suppressed for 10 minutes. A distinct High priority signal can still call
  within that interval. Overlapping 30-second windows therefore do not cause
  repeated calls. Delivery outcomes are recorded in `live/notification_state.sqlite`.
- SMTP and Twilio failures are recorded without secrets. A timed-out request
  might already have been accepted, so the notifier does not automatically
  retry that window. Check provider delivery status if a notification fails.

These are **review alerts**, not confirmed security incidents. The source IP
is the network address recorded by `sshd`; it does not identify a device or
person. The local detail page shows the exact source logs. DeepSeek analysis
remains on demand and is not required for notifications.

## Configuration

Copy `alerts.env.example` to `~/.config/tlcn/alerts.env` on the monitoring VM,
fill in the values, and set permissions to `0600`. Use the Gmail sender's
app password, not its normal password. Google requires 2-Step Verification for
app passwords. Twilio requires an Account SID, Auth Token, and a Twilio number
that can originate outbound calls. The destination must be in E.164 format.
Outbound calling to Vietnam may also require account permissions or an
international Twilio number.

Never put populated credentials in the repository or command line. This file
is read directly by the notifier; it is not sourced as a shell script.

## Check before enabling

```sh
python3 alert_notifier.py --check-config
python3 alert_notifier.py --dry-run 50843baccbc1c79d33d12834
python3 -m unittest -v test_ai_assistant test_alert_notifier
```

The dry run does not send email or create a call. After credentials and a
Twilio caller number are configured, install `alert-notifier.service` under
`/etc/systemd/system/` and enable it with the required administrator approval.
Start it once, check the state log and provider dashboards, then create a
bounded test alert to verify delivery. Merely receiving a Twilio Call SID
shows that Twilio accepted the API request; it does not prove the phone rang.

If sudo is unavailable on the monitor, the `monitor` user can run
`run_alert_notifier.sh` under `flock` from that user's `@reboot` crontab.
This fallback needs no administrator password, but should be checked after a
reboot because cron availability and startup ordering vary by host.
