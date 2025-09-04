rule MalwareTrainingPatterns_Enhanced
{
    meta:
        description = "훈련용 악성코드, 매크로, PE, Powershell, CMD 탐지 룰"
        author = "탐지 엔진 담당"
        date = "2025-09-04"
        version = "2.0"

    strings:
        // Excel 매크로 자동 실행
        $macro_autoopen = "Auto_Open" nocase
        $macro_workbook = "Workbook_Open" nocase
        $macro_createobj = "CreateObject" nocase
        $macro_wscript = "WScript.Shell" nocase
        $macro_download = "URLDownloadToFile" nocase
        $macro_shell = "Shell(" nocase

        // Powershell / CMD 실행
        $ps_powershell = "powershell" nocase
        $ps_invokeweb = "Invoke-WebRequest" nocase
        $cmd = "cmd.exe" nocase
        $cmd_net = "net user" nocase
        $cmd_tasklist = "tasklist" nocase
        $cmd_systeminfo = "systeminfo" nocase
        $cmd_ipconfig = "ipconfig" nocase
        $cmd_netstat = "netstat" nocase

        // PE / EXE 관련
        $exe_ext = ".exe"
        $ps1_ext = ".ps1"
        $pe_header = { 4D 5A }    // MZ 헤더
        $py_marker1 = "subprocess" nocase
        $py_marker2 = "command_executor" nocase

    condition:
        // 조건 강화: 악성 행위/파일 타입/자동 실행 키워드 포함
        any of (
            $macro_autoopen, $macro_workbook, $macro_createobj, $macro_wscript, 
            $macro_download, $macro_shell,
            $ps_powershell, $ps_invokeweb, $cmd, $cmd_net, $cmd_tasklist,
            $cmd_systeminfo, $cmd_ipconfig, $cmd_netstat,
            $exe_ext, $ps1_ext, $pe_header, $py_marker1, $py_marker2
        )
        and filesize < 20MB
}
