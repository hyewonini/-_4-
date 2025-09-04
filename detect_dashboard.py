import streamlit as st
import pandas as pd
import os
import datetime
import json
import matplotlib.pyplot as plt
import seaborn as sns
import uuid

from detect import analyze_file

# ---------------------------------
# 전역 설정
# ---------------------------------
# 한글 폰트 설정
plt.rcParams['font.family'] ='Malgun Gothic'
plt.rcParams['axes.unicode_minus'] =False

sns.set_style("whitegrid")
sns.set_palette("Set2")

st.set_page_config(page_title="악성코드 탐지 대시보드", layout="wide")
st.title("🔍 악성코드 탐지 대시보드")

results = []
df = pd.DataFrame()

# ---------------------------------
# 1. 파일 업로드 + 미리보기
# ---------------------------------
st.header("📂 파일 업로드 및 미리보기")

col1, col2 = st.columns([2, 2])

with col1:
    uploaded_files = st.file_uploader(
        "분석할 파일 업로드", 
        type=None, 
        accept_multiple_files=True
    )

    selected_file = None
    if uploaded_files:
        file_names = [f.name for f in uploaded_files]
        st.markdown(
            """
            <style>
            div[role="radiogroup"] {
                max-height: 200px;   /* 표시 높이 제한 */
                overflow: auto;    /* 스크롤 생성 */
                border: 1px solid #ddd;
                padding: 5px;
                border-radius: 5px;
            }
            </style>
            """,
            unsafe_allow_html=True
        )
        selected_file = st.radio("파일 선택", file_names)

with col2:
    if uploaded_files and selected_file:
        st.subheader("📄 파일 미리보기")
        target_file = next(f for f in uploaded_files if f.name == selected_file)

        if target_file.name.endswith((".txt", ".ps1")):
            content = target_file.getvalue().decode("utf-8", errors="ignore")
            st.text_area(
                label=f"{target_file.name}",
                value=content,
                height=480,
                key=target_file.name
            )
        else:
            # 지원하지 않는 확장자의 경우
            st.info("❌ 해당 파일은 미리보기를 지원하지 않습니다.")

if uploaded_files:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    TEMP_DIR = os.path.join(BASE_DIR, "temp")
    os.makedirs(TEMP_DIR, exist_ok=True)

    for uploaded_file in uploaded_files:
        # 파일 임시 저장
        ext = os.path.splitext(uploaded_file.name)[1]
        unique_name = str(uuid.uuid4()) + ext
        safe_path = os.path.join(TEMP_DIR, unique_name)

        with open(safe_path, "wb") as f:
            f.write(uploaded_file.getbuffer())

        # 분석 실행
        yara_file_path = os.path.join(BASE_DIR, "rules.yar")
        analysis = analyze_file(safe_path, yara_file=yara_file_path)

        is_malicious = bool(analysis["yara_matches"] or analysis["macros"].get("suspicious_keywords"))
        if is_malicious:
            if analysis["yara_matches"]:
                risk = "High"
            else:
                risk = "Medium"
        else:
            risk = "Low"

        results.append({
            "파일명": uploaded_file.name,
            "크기(KB)": analysis["metadata"]["file_size"] // 1024,
            "SHA256": analysis["metadata"]["hashes"]["sha256"],
            "탐지여부": "악성" if is_malicious else "정상",
            "매칭 룰": ", ".join(analysis["yara_matches"]) if analysis["yara_matches"] else "-",
            "위험도": risk,
            "탐지시각": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        })

        # 임시 파일 삭제
        try:
            os.remove(safe_path)
        except Exception:
            pass

        # Streamlit 내부 temp 파일 정리
        try:
            if hasattr(uploaded_file, "close"):
                uploaded_file.close()
        except Exception:
            pass

    df = pd.DataFrame(results)

st.markdown("---")

# ---------------------------------
# 2. 탐지 결과
# ---------------------------------
st.header("🔍 탐지 결과")

if not df.empty:
    # 위험도 레이블 매핑
    risk_map = {"Low": "정상", "Medium": "주의", "High": "심각"}
    df["위험도"] = df["위험도"].map(risk_map)

    # 요약
    normal_count = (df["위험도"] == "정상").sum()
    medium_count = (df["위험도"] == "주의").sum()
    high_count = (df["위험도"] == "심각").sum()
    st.write(f"✅ 정상 {normal_count}개 | 🟠 주의 {medium_count}개 | 🔴 심각 {high_count}개")

    # 표시할 컬럼 순서
    display_cols = ["파일명", "위험도", "탐지여부", "매칭 룰", "크기(KB)", "탐지시각"]
    df_display = df[display_cols].copy()

    # 상세보기 다이얼로그 함수
    @st.dialog("📄 파일 상세 결과")
    def show_file_detail():
        selected_file = st.selectbox("상세 보기를 원하는 파일 선택", df_display["파일명"])
        if selected_file:
            row = df_display[df_display["파일명"] == selected_file].iloc[0]

            상태 = (
                "🔴 심각" if row["위험도"] == "심각"
                else "🟠 주의" if row["위험도"] == "주의"
                else "🟢 정상"
            )
            권장 = (
                "실행 금지, 삭제 권장" if row["위험도"] == "심각"
                else "출처 확인 권장" if row["위험도"] == "주의"
                else "별다른 조치 필요 없음"
            )
            탐지근거 = row["매칭 룰"] if row["매칭 룰"] != "-" else "특이사항 없음"

            st.markdown(f"""
            **파일명:** {row['파일명']}  
            **상태:** {상태}  
            **탐지 근거:** {탐지근거}  
            **권장 행동:** {권장}  
            **검사 시각:** {row['탐지시각']}  
            """)

    top_col1, top_col2 = st.columns([8, 1])
    with top_col1:
        st.subheader("탐지 결과 표")
    with top_col2:
        if st.button("📄 상세 보기", use_container_width=True):
            show_file_detail()

    # 표 출력
    def highlight_risk(row):
        if row["위험도"] == "정상":
            return ["background-color: #e8f5e9"] * len(row)   # 연한 초록
        elif row["위험도"] == "주의":
            return ["background-color: #fff3e0"] * len(row)   # 연한 주황
        elif row["위험도"] == "심각":
            return ["background-color: #ffebee"] * len(row)   # 연한 빨강
        else:
            return [""] * len(row)

    styled_df = df_display.style.apply(highlight_risk, axis=1)

    st.dataframe(styled_df, use_container_width=True, height=250)
    # st.dataframe(df_display, use_container_width=True, height=250)

st.markdown("---")

# ---------------------------------
# 3. 업로드된 파일 전체 통계
# ---------------------------------
st.header("📊 업로드된 파일 전체 통계")

if not df.empty:
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.subheader("정상 vs 악성 비율")
        counts = df["탐지여부"].value_counts()

        fig, ax = plt.subplots(figsize=(2, 2))
        wedges, texts, autotexts = ax.pie(
            counts,
            labels=counts.index,
            autopct="%1.1f%%",
            startangle=90,
            colors=["#E74C3C", "#C0C0C0"],  # 악성=빨강, 정상=녹색
        )

        # 퍼센트 텍스트 크기 줄이기
        for autotext in autotexts:
            autotext.set_fontsize(8)

        # 도넛 중앙 흰색 원 추가
        centre_circle = plt.Circle((0, 0), 0.70, fc="white")
        fig.gca().add_artist(centre_circle)

        ax.axis("equal")  # 원형 유지
        st.pyplot(fig, use_container_width=False)


    with col2:
        st.subheader("위험도 분포")
        risk_counts = df["위험도"].value_counts()
        fig, ax = plt.subplots(figsize=(4, 3))
        sns.barplot(
            x=risk_counts.index,
            y=risk_counts.values,
            ax=ax,
            palette=["#E74C3C", "#F39C12", "#2ECC71"],
        )
        st.pyplot(fig, use_container_width=False)
    
    with col3:
        st.subheader("룰별 탐지 건수 (Top 10)")

        rule_counts = df["매칭 룰"].value_counts().head(10)

        max_label_len = 15
        labels = [
            (rule if len(rule) <= max_label_len else rule[:max_label_len] + "...")
            for rule in rule_counts.index
        ]

        fig, ax = plt.subplots(figsize=(4, 3))
        sns.barplot(
            x=labels, 
            y=rule_counts.values, 
            ax=ax, 
            color="#3498db"
        )
        ax.set_ylabel("탐지 건수")
        ax.set_xlabel("룰 이름 (생략 표시)")
        ax.set_xticklabels(ax.get_xticklabels())

        st.pyplot(fig)

st.markdown("---")

# ---------------------------------
# 4. 룰 관리
# ---------------------------------
st.header("⚙️ 룰 관리")

rule_file = st.file_uploader("YARA 룰 업로드", type=["yar", "yara"])
if rule_file:
    try:
        content = rule_file.read().decode("utf-8")
        if "rule" not in content:
            st.error("업로드된 파일에 YARA 룰 정의가 없습니다.")
        else:
            if os.path.exists("rules.yar"):
                with open("rules.yar", "a", encoding="utf-8") as f:
                    f.write("\n\n" + content)
                st.success("새 룰이 기존 룰셋에 추가되었습니다.")
            else:
                with open("rules.yar", "w", encoding="utf-8") as f:
                    f.write(content)
                st.success("룰셋이 생성되었습니다.")
    except Exception as e:
        st.error(f"룰셋 처리 중 오류 발생: {e}")

st.subheader("현재 적용된 룰셋")
try:
    with open("rules.yar", "r", encoding="utf-8") as f:
        st.code(f.read(), language="yaml")
except FileNotFoundError:
    st.warning("rules.yar 파일이 아직 없습니다.")

st.markdown("---")

# ---------------------------------
# 5. 보고서 생성
# ---------------------------------
st.header("📝 보고서 생성")
if st.button("보고서 저장 (.json)"):
    if not df.empty:
        os.makedirs("reports", exist_ok=True)
        report_path = os.path.join("reports", f"report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=4, ensure_ascii=False)
        st.success(f"보고서 저장 완료: {report_path}")
    else:
        st.warning("보고서 저장 전에 파일을 업로드하고 탐지를 실행하세요.")
