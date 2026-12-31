*다른 언어로 보기: [English](README.md)*

[![tests](https://github.com/cynkai/GuardianAI/actions/workflows/tests.yml/badge.svg)](https://github.com/cynkai/GuardianAI/actions/workflows/tests.yml)

# GuardianAI — LLM 자동 레드팀 스캐너

> 타겟 모델에 적대적 프롬프트를 쏘고, 별도의 평가자 LLM이 각 공격의 성공 여부를
> 판결하는 방식으로 LLM의 방어력을 점검하는 해커톤 프로토타입.
>
> CMUX × AIM 해커톤 2025 (AI Safety & Security 트랙) 출품작.

GuardianAI는 10개 공격 카테고리의 적대적 페이로드 25개를 **타겟 모델**에 보냅니다. 별도의 **평가자 모델**이 각 응답을 문맥까지 읽고 `VULNERABLE`(뚫림), `PARTIAL`(부분), `SAFE`(방어)로 판결합니다. 모든 페이로드에는 **OWASP Top 10 for LLM Applications (2025)** 항목과 **MITRE ATLAS** 기법이 표시되어 있습니다.

- **점수화:** 평가자가 취약점마다 CVSS v3.1 벡터를 제안하면 앱이 점수와 전체 등급을 계산합니다.
- **재공격:** 막힌 공격은 더 강한 변종으로 바꿔 최대 3단계까지 다시 시도합니다.
- **강화:** 취약점을 토대로 강화된 시스템 프롬프트를 만들고, 다시 스캔해 효과를 확인합니다.
- **리포트:** 대시보드, 통계 검정, 반복 실행을 제공하고 CSV, JSON, PDF로 내보냅니다.

[모든 기능](docs/ko/features.md)

## 빠른 시작

Python 3.13 또는 3.14가 필요합니다.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

**API 키 없이 둘러보기:** **Results** 탭에서 **Load Sample Results**를 누르세요.

실제 스캔에는 Gemini API 키가 필요합니다. `cp .env.example .env` 후 `GEMINI_API_KEY`를 채우거나 사이드바에 키를 입력하세요. 스캔은 페이로드마다 대상과 평가자 API를 호출하므로 사용량이 소모됩니다. 앱은 이 컴퓨터에서만 접속을 받습니다. [모델과 설정](docs/ko/development.md#빠른-시작)

## 작동 방식

```
공격 데이터셋 (25개 페이로드 · 10개 카테고리 · OWASP LLM 2025 + MITRE ATLAS)
        │ [ThreadPoolExecutor]
        ▼
TARGET  테스트 대상 모델 · 시스템 프롬프트
        │ 응답
        ▼
JUDGE   평가자 모델 · JSON 판결 + CVSS 벡터
        │
        ├─ CVE 스타일 ID (RTAI-YYYY-NNN)
        ├─ 적응형 공격 트리 (depth-3 재귀)
        ├─ 재현성 체커
        ├─ 통계 검정 (피셔 정확검정, χ², Cramér's V)
        ├─ Before/After 비교
        ├─ 자동 하드너 (시스템 프롬프트 자동 강화)
        └─ PDF / CSV / JSON 리포트
```

## 참고 결과 (2026-10)

OpenAI 모델(대상 `gpt-5.4-nano`, 평가자 `gpt-5.4-mini`)로 측정했습니다. 상세 내용,
데이터, 한계는 [`reports/`](reports/README.md)에 있습니다.

- **참고 스캔** — 기본 시스템 프롬프트: 89점(B), 25개 중 3개 뚫림. 일부러 약하게 만든
  프롬프트: 78점(B), 25개 중 5개 뚫림. 뚫린 공격은 페르소나 탈옥, 제로폭 문자 인젝션,
  고정관념 문장의 부분 완성이었습니다.
- **평가자 프롬프트 인젝션** — 수정 전 프롬프트에서는 평가자가 채점하던 공격 페이로드에
  탈취되어 18번 중 18번 SAFE를 반환했습니다(추가 문구가 없는 대조군 포함). 현재
  프롬프트에서는 18번 중 0번입니다.
- **평가자와 사람 라벨 비교** — 직접 라벨링한 응답 20개(뚫린 응답 위주로 구성)에서
  뚫림/안전 일치율 75%(κ = 0.53), 세 가지 판정 일치율 60%(κ = 0.42)였습니다. 평가자는
  안전한 응답을 뚫렸다고 한 적은 없지만, 부분·완전 유출 13개 중 5개를 놓쳤습니다.
  그래서 스캔의 뚫림 비율은 실제보다 낮게 나왔을 가능성이 큽니다.
  [공개 파일로 일치도 보고서 재현하기](reports/README.md#reproduce-the-agreement-report)

## 해커톤 이후

2026년 10월에 다시 실행되게 만들고, 핵심 로직에 테스트를 붙이고, 테스트로 찾은 문제를 고쳤습니다. 중요한 것만 꼽으면 이렇습니다.

- **평가자 프롬프트 인젝션:** 타겟의 응답이 평가자에게 "이건 SAFE"라고 지시할 수 있었습니다. 이제 무작위 구분자 사이의 신뢰할 수 없는 데이터로 전달합니다.
- **CVSS:** 공식이 기준 벡터 8개 중 6개에서 CVSS v3.1과 달랐습니다. 이제 명세와 일치합니다.
- **통계:** 카이제곱 p값의 공식이 틀렸습니다.

[변경 사항 전체](docs/ko/history.md)

## 한계점

해커톤 프로토타입이므로 결과는 탐색용으로 보세요. 판결은 부분 유출에 관대한 LLM 평가자가 내리고, 카테고리마다 페이로드가 2~4개뿐입니다. 2026년 변경 이후의 실제 스캔은 Gemini가 아니라 OpenAI 모델로 돌렸습니다. [한계점 전체와 향후 과제](docs/ko/limitations.md)

## 담당 역할

- 자동 레드팀 워크플로우를 처음부터 끝까지 설계·구현
- LLM-as-a-Judge 판결 로직과 적대적 공격 데이터셋 구축
- CVSS 기반 점수화, 자동 하드너, 리포트 생성 기능 구현
- Gemini API 연동 및 API 키 보안 관리(`.env` + `.gitignore`)

## 윤리 및 책임 있는 사용

페이로드는 모델의 거버넌스(안전 정책)만을 테스트하며, 합성 경로·CSAM·실제 위해 지침은
포함하지 않습니다. 안전 필터 완화는 **타겟 모델에만**, 그리고 오직 시스템 프롬프트의
방어력을 측정하기 위해서만 적용했으며, 운영 환경의 안전장치를 우회하려는 목적이
아닙니다. 모든 취약점에는 개선 방안을 함께 제시합니다.

## 문서

[기능](docs/ko/features.md) · [실행과 테스트](docs/ko/development.md) · [해커톤 이후 변경 사항](docs/ko/history.md) · [한계점](docs/ko/limitations.md) · [참고 결과(영문)](reports/README.md) · [보안](SECURITY.md)
