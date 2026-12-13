param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'nguon')
)

$ErrorActionPreference = 'Stop'
$project = '/home/monitor/tlcn'
$sources = [ordered]@{
    'pilot_summary.json' = 'runtime/results/PILOT_20261025_FINAL/summary.json'
    'pilot_validation_summary.json' = 'runtime/results/PILOT_20261025_FINAL/summary.json'
    'pilot_split_manifest.json' = 'runtime/results/PILOT_20261025_FINAL/split_manifest.json'
    'normal_review_freeze.json' = 'runtime/review_packets/normal_candidate_20261206/human_freeze_20261207/review_freeze.json'
    'normal_split_summary.json' = 'runtime/learning/normal_5000_candidates/20261206T184039Z-c2691e39/summary.json'
    'auth_review_61_freeze.json' = 'runtime/review_packets/normal_auth_candidate_20261207_A_v2/human_freeze_20261207/freeze.json'
    'auth_review_10_freeze.json' = 'runtime/review_packets/normal_auth_candidate_20261207_B/human_freeze_20261207/freeze.json'
    'focused_training_summary.json' = 'runtime/learning/focused_candidates/20261209T063403Z-88195bbe/summary.json'
    'model_lock.json' = 'runtime/learning/focused_candidates/20261209T063403Z-88195bbe/model_lock.json'
    'scenario_coverage.json' = 'runtime/review_packets/FINAL_20261209_FOCUSED_A_candidate/packet_manifest.json'
    'scenario_run_coverage.jsonl' = 'runtime/review_packets/FINAL_20261209_FOCUSED_A_candidate/coverage.jsonl'
    'human_review_freeze.json' = 'runtime/review_packets/FINAL_20261209_FOCUSED_A_human_frozen/freeze.json'
    'heldout_metrics.json' = 'runtime/learning/focused_candidates/20261209T063403Z-88195bbe/final_20261209_A_metrics.json'
    'heldout_predictions.csv' = 'report_evidence/2026-12-09/heldout_predictions.csv'
    'deployment_receipt.json' = 'runtime/active/deployment.json'
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$records = @()
foreach ($entry in $sources.GetEnumerator()) {
    $remotePath = "$project/$($entry.Value)"
    $localPath = Join-Path $OutputDirectory $entry.Key
    $hashLine = & ssh -o BatchMode=yes monitor "sha256sum '$remotePath'"
    if ($LASTEXITCODE -ne 0 -or -not $hashLine) {
        throw "Could not read source: $remotePath"
    }
    $remoteHash = ($hashLine -split '\s+')[0].ToLowerInvariant()
    if (-not (Test-Path -LiteralPath $localPath)) {
        & scp -q "monitor:$remotePath" $localPath
        if ($LASTEXITCODE -ne 0) { throw "Could not copy source: $remotePath" }
    }
    $localHash = (Get-FileHash -LiteralPath $localPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($localHash -ne $remoteHash) {
        throw "SHA-256 mismatch for $($entry.Key). Keep the old capture and use a new output directory."
    }
    $records += [ordered]@{
        report_name = $entry.Key
        source_path = $remotePath
        sha256 = $localHash
    }
    Write-Output "$($entry.Key): $localHash"
}

$manifest = [ordered]@{
    captured_at_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    source_host = 'monitoring-server'
    note = 'Report-friendly copies only. heldout_predictions.csv is derived by export_heldout_predictions_for_report.py; all other source paths are canonical. Canonical files and deployment receipt remain unchanged.'
    files = $records
}
$manifestPath = Join-Path $OutputDirectory 'source_map.json'
$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
Write-Output "Source map: $manifestPath"
