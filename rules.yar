rule MalwareTrainingPatterns
{
    meta:
        description = "훈련용 악성코드 탐지 룰"
        author = "탐지 엔진 담당"
        date = "2025-09-04"

    strings:
        // Excel 매크로
        $macro1 = "Auto_Open" nocase
        $macro2 = "Workbook_Open" nocase
        $createobject = "CreateObject" nocase
        $wscript = "WScript.Shell" nocase
        $download = "URLDownloadToFile" nocase

        // Powershell / cmd 실행
        $powershell = "powershell" nocase
        $cmd = "cmd.exe" nocase
        $invokeweb = "Invoke-WebRequest" nocase

        // PE / EXE 관련
        $exe_ext = ".exe"
        $ps1_ext = ".ps1"

    condition:
        any of them
}
