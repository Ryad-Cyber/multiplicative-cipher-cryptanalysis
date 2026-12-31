from pathlib import Path
from random import Random
from time import perf_counter

import pandas as pd
import matplotlib.pyplot as plt

from src.cipher import encrypt
from src.modular import generate_valid_keys
from src.brute_force import brute_force
from src.known_plaintext import recover_keys
from src.frequency_analysis import frequency_attack


LENGTHS = [10, 25, 50, 100, 250, 500]
TRIALS = 10
RNG = Random(42)

CORPUS = """
La protection des informations constitue un enjeu majeur
pour les entreprises et les administrations publiques.
Les systemes informatiques doivent garantir la disponibilite,
la confidentialite et l'integrite des donnees.

Les chercheurs developpent des methodes mathematiques
pour analyser les proprietes des algorithmes de chiffrement.
La securite repose notamment sur la difficulte de retrouver
une cle secrete a partir des informations disponibles.

Les progres scientifiques permettent de mieux comprendre
les phenomenes naturels et de proposer des solutions
aux problemes rencontres dans la vie quotidienne.

La France possede un patrimoine culturel remarquable.
Les villes et les villages offrent une grande diversite
de paysages, de traditions et de monuments historiques.

Les technologies numeriques transforment les pratiques
professionnelles et facilitent les echanges entre les
personnes. La formation et la recherche jouent un role
essentiel dans le developpement des connaissances.

Les organisations doivent adapter leurs strategies aux
evolutions economiques et aux besoins de la population.
La cooperation entre les equipes favorise la qualite
des services et la realisation des objectifs communs.

La lecture permet de decouvrir de nouvelles idees et
de mieux comprendre le monde. Les bibliotheques proposent
des ressources variees pour accompagner les apprentissages.
"""

CORPUS = " ".join(CORPUS.upper().split())


def generate_message(length):
    start = RNG.randint(0, len(CORPUS) - length)
    return CORPUS[start:start + length]


def measure(function, *args):
    start = perf_counter()
    result = function(*args)
    elapsed = (perf_counter() - start) * 1000
    return result, elapsed


def run_benchmarks():
    records = []

    for length in LENGTHS:
        for trial in range(TRIALS):

            plaintext = generate_message(length)

            for key in generate_valid_keys():

                ciphertext = encrypt(plaintext, key)

                # Brute Force
                candidates, elapsed = measure(
                    brute_force, ciphertext
                )

                records.append({
                    "method": "Brute Force",
                    "length": length,
                    "trial": trial,
                    "original_key": key,
                    "success": any(
                        c["key"] == key
                        for c in candidates
                    ),
                    "candidate_count": len(candidates),
                    "time_ms": elapsed,
                })

                # Known Plaintext
                known_length = min(5, length)

                candidates, elapsed = measure(
                    recover_keys,
                    plaintext[:known_length],
                    ciphertext[:known_length],
                )

                records.append({
                    "method": "Known Plaintext",
                    "length": length,
                    "trial": trial,
                    "original_key": key,
                    "success": candidates == [key],
                    "candidate_count": len(candidates),
                    "time_ms": elapsed,
                })

                # Frequency Analysis
                candidates, elapsed = measure(
                    frequency_attack, ciphertext
                )

                unique_best = (
                    candidates[0]["score"]
                    < candidates[1]["score"]
                )

                records.append({
                    "method": "Frequency Analysis",
                    "length": length,
                    "trial": trial,
                    "original_key": key,
                    "success": (
                        unique_best
                        and candidates[0]["key"] == key
                    ),
                    "candidate_count": len(candidates),
                    "time_ms": elapsed,
                })

    return pd.DataFrame(records)


def generate_reports(df):

    tables = Path("results/tables")
    graphs = Path("results/graphs")

    tables.mkdir(parents=True, exist_ok=True)
    graphs.mkdir(parents=True, exist_ok=True)

    summary = df.groupby(
        ["method", "length"]
    ).agg(
        experiments=("success", "count"),
        success_rate=("success", "mean"),
        average_time_ms=("time_ms", "mean"),
        median_time_ms=("time_ms", "median"),
        average_candidates=("candidate_count", "mean"),
    ).reset_index()

    summary["success_rate"] *= 100

    df.to_csv(
        tables / "raw_benchmark_results.csv",
        index=False
    )

    summary.to_csv(
        tables / "benchmark_summary.csv",
        index=False
    )

    metrics = [
        (
            "success_rate",
            "Attack success rate (%)",
            "01_Attack_Success_Rate.png"
        ),
        (
            "average_time_ms",
            "Average execution time (ms)",
            "02_Execution_Time_Comparison.png"
        ),
        (
            "average_candidates",
            "Average number of candidates",
            "03_Candidate_Count_Comparison.png"
        ),
    ]

    for metric, ylabel, filename in metrics:

        plt.figure(figsize=(10, 6))

        for method, group in summary.groupby("method"):

            plt.plot(
                group["length"],
                group[metric],
                marker="o",
                linewidth=2,
                label=method,
            )

        plt.xlabel("Message length (characters)")
        plt.ylabel(ylabel)
        plt.title(ylabel + " by message length")
        plt.legend()
        plt.grid(alpha=0.3)
        plt.tight_layout()

        plt.savefig(
            graphs / filename,
            dpi=200
        )

        plt.close()

    return summary


if __name__ == "__main__":

    print("=" * 85)
    print("MULTIPLICATIVE CIPHER - SCIENTIFIC BENCHMARK")
    print("=" * 85)

    df = run_benchmarks()
    summary = generate_reports(df)

    print(f"Message lengths: {LENGTHS}")
    print(f"Valid keys: {len(generate_valid_keys())}")
    print(f"Trials per length and key: {TRIALS}")
    print(f"Cryptograms tested: {len(df) // 3}")
    print(f"Total attack executions: {len(df)}")

    print("\nDETAILED RESULTS\n")
    print(summary.round(4).to_string(index=False))

    print("\nGLOBAL PERFORMANCE\n")

    global_results = df.groupby("method").agg(
        success_rate=("success", "mean"),
        average_time_ms=("time_ms", "mean"),
    )

    global_results["success_rate"] *= 100

    print(global_results.round(4).to_string())

    print("\nCSV reports generated: 2")
    print("Scientific graphs generated: 3")
    print("Benchmark status: COMPLETED")