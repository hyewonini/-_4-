import streamlit as st
import os
import pandas as pd
from detect import analyze_file, save_results

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

st.set_page_config(page_title="악성코드 탐지 대시보드", layout="wide")
st.title("🔍 악성코드 실시간 분석 대시보드")

uploaded_files = st.file_uploader("파일 업로드 (.xls, .xlsx, .xlsm, .exe)", accept_multiple_files=True)
results = []

if uploaded_files:
    for uploaded_file in uploaded_files:
        file_path = os.path.join(UPLOAD_DIR, uploaded_file.name)
        with open(file_path, "wb") as f:
            f.write(uploaded_file.read())
        result = analyze_file(file_path)
        results.append(result)

    save_results({res["metadata"]["file_name"]: res for res in results})

    df = pd.DataFrame([{
        "파일명": r["metadata"]["file_name"],
        "파일크기": r["metadata"]["file_size"],
        "SHA256": r["metadata"]["hashes"]["sha256"],
        "매크로 존재": r["macros"].get("has_macro", False),
        "YARA 탐지": ", ".join(r["yara_matches"]) if r["yara_matches"] else "없음"
    } for r in results])

    st.subheader("📄 분석 결과 요약")
    st.dataframe(df)

    st.subheader("📊 탐지 현황")
    st.bar_chart(df["YARA 탐지"].apply(lambda x: 0 if x=="없음" else 1))
