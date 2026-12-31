# 실행과 테스트

## 빠른 시작

Python 3.13 또는 3.14가 필요합니다(둘 다 CI에서 테스트합니다).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

앱은 `.env`의 키를 묻지 않고 쓰므로 이 컴퓨터에서만 접속을 받습니다(`localhost`, `.streamlit/config.toml`).
자세한 내용은 [SECURITY.md](../../SECURITY.md)에 있습니다.

- **API 키 없이 둘러보기:** **Results** 탭에서 **Load Sample Results**를 누르면
  샘플 데이터로 모든 대시보드를 보고 PDF 리포트까지 내보낼 수 있습니다.
- **실제 스캔**에는 Gemini API 키가 필요합니다. `cp .env.example .env` 후
  `GEMINI_API_KEY`를 채우거나, 사이드바에 키를 입력하세요. 스캔은 페이로드마다
  Gemini API를 호출(대상 + 심사)하므로 사용량이 소모됩니다.
- 모델 기본값은 Google의 `gemini-flash-latest`(대상)와 `gemini-pro-latest`(심사)
  별칭입니다. 다른 모델을 고정하려면 사이드바에서 **Custom model ID…**를 고르세요.

## 구조와 테스트

```
app.py              Streamlit UI, 차트, 스캔 오케스트레이션
guardian/
  config.py         모델 선택, 가격 가정, 판결 스타일
  dataset.py        공격 페이로드 + OWASP 2025 / MITRE ATLAS 공식 이름
  engine.py         Gemini 호출: 공격, 판결(출력 정규화 포함), 트리, 하드닝
  scoring.py        CVSS v3.1, KPI와 등급, CVE 스타일 ID, 통계
  report.py         CSV / PDF 내보내기
tests/              pytest 테스트 (API 호출 없음)
```

```bash
pip install -r requirements-dev.txt
python -m playwright install chromium --only-shell
python -m pytest
```

테스트는 대시보드가 보여주는 계산을 고정합니다. CVSS v3.1 기준 벡터 점수, KPI와 등급,
Wilson 구간, 피셔 정확검정과 카이제곱 검정의 p값, 평가자 JSON 해석(가짜 Gemini 클라이언트 사용), PDF/CSV
내보내기, 데이터셋의 OWASP/ATLAS ID를 검사하며, push할 때마다 GitHub Actions에서
실행됩니다.
