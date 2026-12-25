import re
from functools import lru_cache
from sentence_transformers import SentenceTransformer, util


@lru_cache(maxsize=1)
def model():
    return SentenceTransformer("all-MiniLM-L6-v2")


def split_skills(text):
    return [s.strip().lower() for s in text.split(",") if s.strip()]


def has_skill(skill, text):
    return re.search(r"(?<!\w)" + re.escape(skill) + r"(?!\w)", text) is not None


def match(job, cand):
    """Return (score 0-100, matched skills, missing skills)."""
    profile = f"{cand['skills']}. {cand['projects']}. {cand['resume']}"
    text = profile.lower()
    required = split_skills(job["skills"])
    matched = [s for s in required if has_skill(s, text)]
    missing = [s for s in required if s not in matched]

    vectors = model().encode(
        [f"{job['title']}. {job['skills']}. {job['description']}", profile],
        convert_to_tensor=True,
    )
    meaning = max(0.0, float(util.cos_sim(vectors[0], vectors[1])))
    coverage = len(matched) / len(required) if required else 0
    return round(100 * (0.6 * coverage + 0.4 * meaning)), matched, missing