from pathlib import Path
from time import perf_counter

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.modular import generate_valid_keys, modular_inverse, MODULUS
from src.cipher import encrypt, decrypt
from src.brute_force import brute_force
from src.known_plaintext import recover_keys
from src.frequency_analysis import (
    frequency_attack,
    letter_frequencies,
    chi_squared_score,
    FRENCH_FREQUENCIES,
)
from src.key_recovery import automatic_recovery
from src.challenge_analysis import exhaustive_report, plausibility_score
from src.vigenere import encrypt as vigenere_encrypt, DEFAULT_KEYWORD_DICTIONARY
from src.theme import inject, pill


st.set_page_config(
    page_title="CryptaPFA | Cryptanalysis & Key Recovery",
    page_icon="🔐",
    layout="wide",
)

inject(st)

st.markdown(
    "<h1>Crypta<span class='brand-cyan'>PFA</span></h1>"
    "<p class='cp-caption'>Cryptanalysis &amp; Key Recovery &mdash; "
    "Multiplicative Cipher &mdash; Final Year Project (PFA)</p>",
    unsafe_allow_html=True,
)

st.sidebar.markdown(
    "<div class='cp-brand'>"
    "<div class='cp-brand-mark'>C</div>"
    "<div class='cp-brand-text'>"
    "<h3>Crypta<span style='color:#22d3ee'>PFA</span></h3>"
    "<p>Final Year Project &mdash; Subject 16</p>"
    "</div>"
    "</div>"
    "<div class='cp-nav-label'>Navigation</div>",
    unsafe_allow_html=True,
)

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Encryption & Decryption",
        "Brute Force Attack",
        "Known Plaintext Attack",
        "Frequency Analysis",
        "Automatic Key Recovery",
        "Scientific Benchmarks",
        "Final Challenge",
    ],
    label_visibility="collapsed",
)

st.sidebar.markdown("<hr/>", unsafe_allow_html=True)
st.sidebar.markdown(
    "<div class='cp-sidebar-footer'>Multiplicative cipher &mdash; modulus 26"
    "<br/>12 valid keys &middot; Python</div>",
    unsafe_allow_html=True,
)

KEYS = generate_valid_keys()

SAMPLE = (
    "LA CRYPTOGRAPHIE PERMET DE PROTEGER LES INFORMATIONS "
    "ET DE GARANTIR LA CONFIDENTIALITE DES COMMUNICATIONS. "
    "LA CRYPTANALYSE ETUDIE LES FAIBLESSES DES ALGORITHMES "
    "DE CHIFFREMENT POUR RETROUVER LES MESSAGES ORIGINAUX."
)

SAMPLE_CIPHER = encrypt(SAMPLE, 17)

PROFESSOR_CIPHERTEXT = "Dzrlzyt, ui ufmu pr GXWK"


def confidence_pill(status: str) -> str:
    mapping = {
        "UNIQUE KEY RECOVERED": "success",
        "MOST PROBABLE KEY": "warn",
        "AMBIGUOUS RESULT": "warn",
        "NO VALID SOLUTION": "danger",
    }
    return pill(status, mapping.get(status, "warn"))


def display_recovery(result):
    c1, c2, c3 = st.columns(3)
    c1.metric(
        "Recovered key",
        str(result["recovered_key"])
        if result["recovered_key"] is not None
        else "Unknown",
    )
    c2.metric("Remaining candidates", result["candidate_count"])
    c3.metric("Execution time", f"{result['execution_time_ms']:.4f} ms")

    st.markdown(
        f"**Method:** {result['method']} &nbsp;&nbsp;"
        f"{confidence_pill(result['status'])}",
        unsafe_allow_html=True,
    )

    if result["status"] == "MOST PROBABLE KEY":
        st.caption(
            "Statistical prediction, not mathematical certainty. "
            f"Score gap to runner-up: {result['score_gap']:.4f}."
        )

    if result["plaintext"] is not None:
        st.subheader("Recovered plaintext")
        st.code(result["plaintext"], language=None)

        inv = modular_inverse(result["recovered_key"])
        st.caption(
            f"Modular inverse of key {result['recovered_key']}: {inv} "
            f"&mdash; verification: {result['recovered_key']} x {inv} mod "
            f"{MODULUS} = {(result['recovered_key'] * inv) % MODULUS}"
        )

    if result["candidates"]:
        st.subheader("Candidate ranking")
        df = pd.DataFrame(result["candidates"])
        st.dataframe(df, hide_index=True, width='stretch')
        st.download_button(
            "Export candidates (CSV)",
            df.to_csv(index=False),
            file_name="candidates.csv",
            mime="text/csv",
        )


# ---------------------------------------------------------------------------
# OVERVIEW
# ---------------------------------------------------------------------------
if page == "Overview":
    st.header("Project Overview")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Valid keys", len(KEYS))
    c2.metric("Attack methods", 4)
    c3.metric("Modulus", MODULUS)
    c4.metric("Benchmarked executions", 2160)

    st.subheader("Mathematical model")
    st.latex(r"C \equiv a \cdot P \pmod{26}")
    st.latex(r"P \equiv a^{-1} \cdot C \pmod{26}")
    st.latex(r"\gcd(a, 26) = 1")

    st.subheader("Valid keys and modular inverses")
    key_df = pd.DataFrame([
        {
            "Key": key,
            "Modular inverse": modular_inverse(key),
            "Verification (key x inverse mod 26)": (key * modular_inverse(key)) % 26,
        }
        for key in KEYS
    ])
    st.dataframe(key_df, hide_index=True, width='stretch')

    fig = px.bar(
        key_df, x="Key", y="Modular inverse",
        title="Modular inverse by valid key",
        color_discrete_sequence=["#22d3ee"],
    )
    fig.update_layout(template="plotly_dark", plot_bgcolor="#0b0f14", paper_bgcolor="#0b0f14")
    st.plotly_chart(fig, width='stretch')

    st.subheader("Implemented attacks")
    st.markdown("""
    - **Brute Force** &mdash; exhaustive exploration of the 12-key keyspace.
    - **Known Plaintext** &mdash; modular equation solving from a known fragment.
    - **Frequency Analysis** &mdash; chi-squared statistical ranking against French letter frequencies.
    - **Automatic Recovery** &mdash; combined engine (known plaintext + frequency fallback).
    """)


# ---------------------------------------------------------------------------
# ENCRYPTION / DECRYPTION
# ---------------------------------------------------------------------------
elif page == "Encryption & Decryption":
    st.header("Encryption and Decryption")

    operation = st.radio("Operation", ["Encrypt", "Decrypt"], horizontal=True)

    text = st.text_area(
        "Input message",
        "BONJOUR LA CRYPTOGRAPHIE" if operation == "Encrypt" else SAMPLE_CIPHER,
        height=150,
    )

    if operation == "Encrypt":
        key = st.selectbox("Secret key", KEYS)
        st.metric("Modular inverse", modular_inverse(key))
    else:
        key = st.selectbox("Secret key", ["Unknown Key"] + KEYS)
        advanced_mode = False
        if key == "Unknown Key":
            st.info("Automatic cryptanalysis will be launched on execution.")
            advanced_mode = st.checkbox(
                "Also try advanced cryptanalysis mode (Vigenere) if the main "
                "method finds nothing plausible",
                value=True,
            )
        else:
            st.metric("Modular inverse", modular_inverse(key))

    if st.button("Execute", type="primary"):
        if not text.strip():
            st.warning("Enter a message first.")
        elif operation == "Encrypt":
            result = encrypt(text, key)
            st.success("Encryption completed")
            st.code(result, language=None)
        elif key == "Unknown Key":
            result = automatic_recovery(text)
            display_recovery(result)

            low_confidence = (
                result["plaintext"] is None
                or plausibility_score(result["plaintext"]) < 0.6
            )
            if advanced_mode and low_confidence:
                with st.spinner("Main method inconclusive -- trying advanced cryptanalysis mode (Vigenere)..."):
                    report = exhaustive_report(text)

                if report["confident"] and not report["solved_by_main_method"]:
                    best = report["best_candidate"]
                    st.divider()
                    st.markdown(pill("SOLVED IN ADVANCED MODE (Vigenere)", "warn"), unsafe_allow_html=True)
                    st.code(best["plaintext"], language=None)
                    verification = vigenere_encrypt(best["plaintext"], best["key"])
                    st.caption(
                        f"Keyword = {best['key']!r}. Round-trip verification: "
                        f"{'MATCH' if verification == text else 'MISMATCH'}."
                    )
        else:
            result = decrypt(text, key)
            st.success("Decryption completed")
            st.code(result, language=None)


# ---------------------------------------------------------------------------
# BRUTE FORCE
# ---------------------------------------------------------------------------
elif page == "Brute Force Attack":
    st.header("Brute Force Attack")
    st.caption("Exhaustive exploration of every valid key (keyspace coverage, not exact-key guarantee).")

    ciphertext = st.text_area("Intercepted ciphertext", SAMPLE_CIPHER, height=100)

    if st.button("Launch brute force", type="primary"):
        start = perf_counter()
        candidates = brute_force(ciphertext)
        elapsed = (perf_counter() - start) * 1000

        c1, c2 = st.columns(2)
        c1.metric("Keys tested", f"{len(candidates)}/{len(KEYS)}")
        c2.metric("Execution time", f"{elapsed:.4f} ms")

        df = pd.DataFrame(candidates)
        st.dataframe(df, hide_index=True, width='stretch')
        st.caption(
            "Keyspace coverage is 100% (every valid key was tried); this does not "
            "mean the correct plaintext was identified without further analysis."
        )
        st.download_button(
            "Export candidates (CSV)", df.to_csv(index=False),
            file_name="brute_force_candidates.csv", mime="text/csv",
        )


# ---------------------------------------------------------------------------
# KNOWN PLAINTEXT
# ---------------------------------------------------------------------------
elif page == "Known Plaintext Attack":
    st.header("Known Plaintext Attack")
    st.caption("Recovers candidate keys by solving the modular equation from a known fragment.")

    col1, col2 = st.columns(2)
    plaintext_fragment = col1.text_input("Known plaintext fragment", "BONJOUR")
    ciphertext_fragment = col2.text_input("Corresponding ciphertext fragment", encrypt("BONJOUR", 7))

    if st.button("Recover key", type="primary"):
        if len(plaintext_fragment) != len(ciphertext_fragment):
            st.error("Plaintext and ciphertext fragments must have the same length.")
        else:
            start = perf_counter()
            keys = recover_keys(plaintext_fragment, ciphertext_fragment)
            elapsed = (perf_counter() - start) * 1000

            c1, c2 = st.columns(2)
            c1.metric("Candidate keys", len(keys))
            c2.metric("Execution time", f"{elapsed:.4f} ms")

            if len(keys) == 1:
                st.markdown(confidence_pill("UNIQUE KEY RECOVERED"), unsafe_allow_html=True)
                st.metric("Recovered key", keys[0])
                st.metric("Modular inverse", modular_inverse(keys[0]))
            elif len(keys) > 1:
                st.markdown(pill("MULTIPLE CANDIDATES", "warn"), unsafe_allow_html=True)
                st.write(keys)
            else:
                st.markdown(confidence_pill("NO VALID SOLUTION"), unsafe_allow_html=True)
                st.caption("The fragment is inconsistent with any valid key.")


# ---------------------------------------------------------------------------
# FREQUENCY ANALYSIS
# ---------------------------------------------------------------------------
elif page == "Frequency Analysis":
    st.header("Frequency Analysis")
    st.caption("Chi-squared comparison against French letter frequencies; ranks keys by statistical plausibility.")

    ciphertext = st.text_area("Ciphertext", SAMPLE_CIPHER, height=100)

    if st.button("Run frequency analysis", type="primary"):
        start = perf_counter()
        candidates = frequency_attack(ciphertext)
        elapsed = (perf_counter() - start) * 1000

        best = candidates[0]
        gap = candidates[1]["score"] - best["score"] if len(candidates) > 1 else None

        c1, c2, c3 = st.columns(3)
        c1.metric("Best candidate key", best["key"])
        c2.metric("Chi-square score", f"{best['score']:.3f}")
        c3.metric("Execution time", f"{elapsed:.4f} ms")

        if gap is not None:
            confidence = "High" if gap > 20 else "Low"
            st.caption(f"Score gap to runner-up: {gap:.3f} &mdash; confidence: {confidence}.")

        st.subheader("Key ranking")
        df = pd.DataFrame(candidates)
        st.dataframe(df, hide_index=True, width='stretch')

        st.subheader("Letter frequency: ciphertext vs. observed vs. French reference")
        freqs = letter_frequencies(ciphertext)
        decoded_freqs = letter_frequencies(best["plaintext"])

        chart_df = pd.DataFrame({
            "Letter": list(freqs.keys()),
            "Ciphertext": list(freqs.values()),
            "Best decryption": list(decoded_freqs.values()),
            "French reference": [FRENCH_FREQUENCIES[l] for l in freqs.keys()],
        })

        fig = go.Figure()
        fig.add_bar(x=chart_df["Letter"], y=chart_df["Ciphertext"], name="Ciphertext", marker_color="#3b82f6")
        fig.add_bar(x=chart_df["Letter"], y=chart_df["Best decryption"], name="Best decryption", marker_color="#22d3ee")
        fig.add_scatter(x=chart_df["Letter"], y=chart_df["French reference"], name="French reference", mode="lines", line=dict(color="#f59e0b"))
        fig.update_layout(
            barmode="group", template="plotly_dark",
            plot_bgcolor="#0b0f14", paper_bgcolor="#0b0f14",
            title="Letter frequency comparison (%)",
        )
        st.plotly_chart(fig, width='stretch')

        st.subheader("Recovered plaintext (best candidate)")
        st.code(best["plaintext"], language=None)


# ---------------------------------------------------------------------------
# AUTOMATIC KEY RECOVERY
# ---------------------------------------------------------------------------
elif page == "Automatic Key Recovery":
    st.header("Automatic Key Recovery")
    st.caption("Combined engine: known-plaintext attack when a fragment is given, falling back to frequency analysis.")

    ciphertext = st.text_area("Ciphertext", SAMPLE_CIPHER, height=100)

    use_known = st.checkbox("I know a plaintext fragment")

    known_plaintext, offset = None, 0
    if use_known:
        col1, col2 = st.columns([3, 1])
        known_plaintext = col1.text_input("Known plaintext fragment", "LA")
        offset = col2.number_input("Offset in ciphertext", min_value=0, value=0, step=1)

    if st.button("Run automatic recovery", type="primary"):
        result = automatic_recovery(ciphertext, known_plaintext if use_known else None, offset)
        display_recovery(result)


# ---------------------------------------------------------------------------
# SCIENTIFIC BENCHMARKS
# ---------------------------------------------------------------------------
elif page == "Scientific Benchmarks":
    st.header("Scientific Benchmarks")
    st.caption("Precomputed results from src/benchmark.py: 6 message lengths x 12 keys x 10 trials x 3 methods = 2160 attack executions.")

    tables = Path("results/tables")
    graphs = Path("results/graphs")

    summary_path = tables / "benchmark_summary.csv"

    if summary_path.exists():
        summary = pd.read_csv(summary_path)
        st.subheader("Summary table")
        st.dataframe(summary, hide_index=True, width='stretch')

        st.subheader("Attack success rate by message length")
        fig = px.line(
            summary, x="length", y="success_rate", color="method", markers=True,
            labels={"length": "Message length (characters)", "success_rate": "Success rate (%)"},
        )
        fig.update_layout(template="plotly_dark", plot_bgcolor="#0b0f14", paper_bgcolor="#0b0f14")
        st.plotly_chart(fig, width='stretch')

        st.subheader("Average execution time by message length")
        fig2 = px.line(
            summary, x="length", y="average_time_ms", color="method", markers=True,
            labels={"length": "Message length (characters)", "average_time_ms": "Average time (ms)"},
        )
        fig2.update_layout(template="plotly_dark", plot_bgcolor="#0b0f14", paper_bgcolor="#0b0f14")
        st.plotly_chart(fig2, width='stretch')

        st.caption(
            "Keyspace coverage (brute force always tests all 12 keys) is distinct from "
            "exact-key recovery rate (whether the correct key is identified as the single best candidate)."
        )
    else:
        st.warning("No benchmark results found. Run `python -m src.benchmark` to generate them.")

    for img in sorted(graphs.glob("*.png")) if graphs.exists() else []:
        st.image(str(img), caption=img.stem.replace("_", " "))


# ---------------------------------------------------------------------------
# FINAL CHALLENGE
# ---------------------------------------------------------------------------
elif page == "Final Challenge":
    st.header("Final Challenge")
    st.caption("The professor's intercepted cryptogram, analysed with every attack this project implements.")

    ciphertext = st.text_input("Cryptogram", PROFESSOR_CIPHERTEXT)

    with st.expander("Advanced cryptanalysis mode (Vigenere keyword dictionary)"):
        st.caption(
            "The main method below is the multiplicative/affine cipher (mod 26). "
            "If it finds nothing plausible, a separate advanced mode tries the "
            "Vigenere cipher: a statistical key-length attack, plus a dictionary "
            "of candidate keywords you can edit."
        )
        keyword_input = st.text_input(
            "Candidate keywords (comma-separated)",
            ", ".join(DEFAULT_KEYWORD_DICTIONARY),
        )

    if st.button("Run exhaustive cryptanalysis", type="primary"):
        keywords = [k.strip() for k in keyword_input.split(",") if k.strip()]

        with st.spinner("Running brute force, affine, extended-alphabet and Vigenere search..."):
            report = exhaustive_report(ciphertext, vigenere_keywords=keywords)

        c1, c2, c3 = st.columns(3)
        c1.metric("Candidates tested", report["candidates_tested"])
        c2.metric(
            "Non-invertible key possible",
            "Yes" if report["non_invertible_key_possible"] else "No",
        )
        c3.metric("Confident result", "Yes" if report["confident"] else "No")

        if report["confident"] and report["solved_by_main_method"]:
            st.markdown(confidence_pill("UNIQUE KEY RECOVERED"), unsafe_allow_html=True)
            st.code(report["best_candidate"]["plaintext"], language=None)

        elif report["confident"]:
            best = report["best_candidate"]
            st.markdown(pill("SOLVED IN ADVANCED MODE", "warn"), unsafe_allow_html=True)
            st.warning(report["conclusion"])
            st.code(best["plaintext"], language=None)

            if "Vigenere" in best["source"]:
                verification = vigenere_encrypt(best["plaintext"], best["key"])
                matches = verification == ciphertext
                st.caption(
                    f"Method: Vigenere, keyword = {best['key']!r}. "
                    f"Round-trip verification (re-encrypting the recovered plaintext "
                    f"reproduces the exact cryptogram): "
                    f"{'MATCH' if matches else 'MISMATCH'}."
                )
                st.code(f"encrypt({best['plaintext']!r}, {best['key']!r}) == {verification!r}", language=None)

            st.subheader("Why the main method (multiplicative/affine) was excluded first")
            st.markdown("""
            - All 12 valid multiplicative keys and all 312 affine combinations
              (mod 26) were tried &mdash; none produce readable text.
            - Non-invertible keys are excluded by proof (see metric above).
            - Only after this exhaustive negative result did advanced mode
              (polyalphabetic ciphers) run.
            """)

        else:
            st.markdown(pill("NO CONFIDENT SOLUTION", "danger"), unsafe_allow_html=True)
            st.error(report["conclusion"])

            st.subheader("Why the standard multiplicative cipher is mathematically excluded")
            st.markdown("""
            - **All 12 valid multiplicative keys** (mod 26) were tried &mdash; none produce
              readable French or English text.
            - **All 312 affine combinations** (a, b) mod 26 were tried &mdash; same result.
            - **Non-invertible ("broken") keys** are also excluded: if the cipher had
              used a key *a* with gcd(a, 26) = d &gt; 1, every ciphertext letter index
              would need to be divisible by d. The report above verifies this
              programmatically for this exact cryptogram.
            - **Extended alphabets** (mixed-case, +digits, full printable ASCII) and
              moduli 26&ndash;256 were also searched, without a plausible result.
            - **Vigenere** (statistical attack and keyword dictionary) was also
              tried, without a plausible result.
            """)
            st.info(
                "This is reported as an open, unresolved result rather than a "
                "fabricated plaintext. The most likely explanations are a "
                "transcription difference in the cryptogram, a cipher outside this "
                "search, or a keyword not in the dictionary above &mdash; try adding "
                "more candidate keywords, or confirm with the professor."
            )

        st.subheader("Top candidates by plausibility score")
        st.dataframe(pd.DataFrame(report["top_candidates"]), hide_index=True, width='stretch')
        st.caption(
            "Plausibility is the fraction of words recognised as real English/French "
            "vocabulary (via word-frequency data). It is a diagnostic signal, never a "
            "certainty claim."
        )
