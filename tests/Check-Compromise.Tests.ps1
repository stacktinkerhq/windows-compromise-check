BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:ScriptPath = Join-Path $script:RepoRoot 'Check-Compromise.ps1'
    $script:OutDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cc-test-" + [guid]::NewGuid())
}

AfterAll {
    if (Test-Path -LiteralPath $script:OutDir) {
        Remove-Item -LiteralPath $script:OutDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Check-Compromise.ps1' {
    It 'exists' {
        Test-Path -LiteralPath $script:ScriptPath | Should -BeTrue
    }

    It 'parses without errors' {
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$null, [ref]$errors) | Out-Null
        $errors.Count | Should -Be 0
    }

    It 'produces both report files and exits cleanly' {
        $result = & $script:ScriptPath -OutputPath $script:OutDir -EventDays 1
        $result.JsonReport | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath $result.JsonReport | Should -BeTrue
        Test-Path -LiteralPath $result.Markdown | Should -BeTrue
    }

    It 'writes a report with the expected sections' {
        $json = Get-Content -LiteralPath (Join-Path $script:OutDir 'compromise-report.json') -Raw | ConvertFrom-Json
        $json.Tool | Should -Be 'Check-Compromise'
        $json.PSObject.Properties.Name | Should -Contain 'Defender'
        $json.PSObject.Properties.Name | Should -Contain 'Network'
        $json.PSObject.Properties.Name | Should -Contain 'Findings'
        $json.System.ComputerName | Should -Not -BeNullOrEmpty
    }

    It 'marks the machine as unchanged: only report files are written' {
        $files = Get-ChildItem -LiteralPath $script:OutDir -File | Select-Object -ExpandProperty Name
        $files | Should -Contain 'compromise-report.json'
        $files | Should -Contain 'compromise-report.md'
        $files.Count | Should -Be 2
    }
}
