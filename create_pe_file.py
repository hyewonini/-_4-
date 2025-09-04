import subprocess
import os

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

def create_pe_file():
    """
    정보 수집용 PE(EXE) 생성
    실행 시 PE 결과도 uploads 폴더에 저장
    """
    code = f'''
import subprocess
import os

UPLOAD_DIR = r"{UPLOAD_DIR}"

def run_commands():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    result_path = os.path.join(UPLOAD_DIR, "pe_result.txt")
    with open(result_path, "w") as f:
        # systeminfo
        systeminfo_result = subprocess.run(["systeminfo"], capture_output=True, text=True)
        f.write("=== SYSTEMINFO 결과 ===\\n" + systeminfo_result.stdout + "\\n\\n")
        # ipconfig /all
        ipconfig_result = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True)
        f.write("=== IPCONFIG/ALL 결과 ===\\n" + ipconfig_result.stdout + "\\n\\n")
        # net user
        net_user_result = subprocess.run(["net", "user"], capture_output=True, text=True)
        f.write("=== NET USER 결과 ===\\n" + net_user_result.stdout + "\\n\\n")
        # tasklist /svc
        tasklist_result = subprocess.run(["tasklist", "/svc"], capture_output=True, text=True)
        f.write("=== TASKLIST/SVC 결과 ===\\n" + tasklist_result.stdout + "\\n\\n")
        # netstat -an
        netstat_result = subprocess.run(["netstat", "-an"], capture_output=True, text=True)
        f.write("=== NETSTAT -AN 결과 ===\\n" + netstat_result.stdout + "\\n\\n")
    print("✅ PE 실행 완료. pe_result.txt 확인")

if __name__ == "__main__":
    run_commands()
'''

    py_file = os.path.join(UPLOAD_DIR, "pe_temp.py")
    exe_file = os.path.join(UPLOAD_DIR, "pe_training.exe")

    # 임시 Python 파일 생성
    with open(py_file, "w", encoding="utf-8") as f:
        f.write(code)

    try:
        subprocess.run(["pip", "install", "pyinstaller"], check=True)
        subprocess.run([
            "pyinstaller",
            "--onefile",
            "--distpath", UPLOAD_DIR,
            "--name", "pe_training",
            py_file
        ], check=True)
        print(f"✅ PE 파일 생성 완료: {exe_file}")
    except subprocess.CalledProcessError as e:
        print(f"❌ PE 생성 중 오류 발생: {e}")

    # 임시 파일 삭제
    try:
        os.remove(py_file)
        spec_file = os.path.join(UPLOAD_DIR, "pe_temp.spec")
        if os.path.exists(spec_file):
            os.remove(spec_file)
    except:
        pass

if __name__ == "__main__":
    create_pe_file()
