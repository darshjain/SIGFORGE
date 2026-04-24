# Sigforge Evaluation Results

Generated from `20` gold questions against Ollama model `gemma3:1b`.

## Summary

| Metric                     | Value |
| -------------------------- | ----- |
| Questions                  | 20 |
| Valid rules produced       | 19 (95.0%) |
| Mean precision             | 0.053 |
| Mean recall                | 0.053 |
| Mean F1                    | 0.053 |
| Median latency (s)         | 11.18 |
| Mean reflection iterations | 2.11 |

## Per-question results

| ID | Technique | Iterations | Precision | Recall | F1 | Latency (s) | Status |
| -- | --------- | ---------- | --------- | ------ | -- | ----------- | ------ |
| `q-ps-encoded` | `T1059.001` | 2 | 0.00 | 0.00 | 0.00 | 12.3 | ok |
| `q-ps-iex-download` | `T1059.001` | 2 | 0.00 | 0.00 | 0.00 | 13.9 | ok |
| `q-office-cmd-child` | `T1059.003` | 2 | 0.00 | 0.00 | 0.00 | 12.3 | ok |
| `q-lsass-access` | `T1003.001` | 2 | 1.00 | 1.00 | 1.00 | 12.1 | ok |
| `q-regsvr32-scrobj` | `T1218.010` | 3 | 0.00 | 0.00 | 0.00 | 16.1 | ok |
| `q-wmi-child` | `T1047` | 2 | 0.00 | 0.00 | 0.00 | 10.4 | ok |
| `q-rdp-inbound-external` | `T1021.001` | 3 | 0.00 | 0.00 | 0.00 | 16.3 | ok |
| `q-remote-thread-injection` | `T1055` | 2 | 0.00 | 0.00 | 0.00 | 11.2 | ok |
| `q-windows-failed-logon-burst` | `T1110` | 2 | 0.00 | 0.00 | 0.00 | 10.7 | ok |
| `q-windows-new-account` | `T1136.001` | 2 | 0.00 | 0.00 | 0.00 | 10.2 | ok |
| `q-linux-revshell-bash` | `T1059.004` | 2 | 0.00 | 0.00 | 0.00 | 10.6 | ok |
| `q-linux-sudoers-tamper` | `T1548.003` | 0 | 0.00 | 0.00 | 0.00 | 17.1 | failed |
| `q-linux-log-clear` | `T1070.002` | 2 | 0.00 | 0.00 | 0.00 | 10.4 | ok |
| `q-aws-admin-policy-attach` | `T1098` | 2 | 0.00 | 0.00 | 0.00 | 11.2 | ok |
| `q-aws-s3-public-acl` | `T1530` | 2 | 0.00 | 0.00 | 0.00 | 10.2 | ok |
| `q-aws-ebs-share` | `T1578` | 2 | 0.00 | 0.00 | 0.00 | 12.5 | ok |
| `q-windows-logontype-anomalous` | `T1078` | 2 | 0.00 | 0.00 | 0.00 | 11.3 | ok |
| `q-certutil-download` | `T1105` | 2 | 0.00 | 0.00 | 0.00 | 11.0 | ok |
| `q-bitsadmin-transfer` | `T1105` | 2 | 0.00 | 0.00 | 0.00 | 10.5 | ok |
| `q-powershell-bitstransfer` | `T1197` | 2 | 0.00 | 0.00 | 0.00 | 10.6 | ok |
