"""
RapidFuzz-based Name Matching Engine.
Tailored for Indian naming conventions:
- Initials handling (e.g. 'Amirtharaj T K' vs 'T. K. Amirtharaj')
- Expansion / contraction of single-letter initials
- Honorifics / titles stripping (Mr., Dr., Shri, Smt., Er., Prof.)
- Multi-token order invariance (e.g., 'Dhashyanth Nedumaran' vs 'Nedumaran Dhashyanth')
"""

import re
from typing import Tuple, Dict, Any, List
from rapidfuzz import fuzz
from src.config import settings

HONORIFICS = {
    "mr", "mrs", "ms", "dr", "shri", "smt", "prof", "er", "adv", "master", "kumar", "kumari"
}

def clean_and_tokenize(name: str) -> List[str]:
    """Cleans punctuation, lowercases, removes honorifics, and returns tokens."""
    if not name:
        return []
    # Replace dots and hyphens with spaces
    cleaned = re.sub(r"[.\-_,]", " ", name.lower())
    # Remove non-alphabet characters
    cleaned = re.sub(r"[^a-z\s]", "", cleaned)
    tokens = [t.strip() for t in cleaned.split() if t.strip()]
    # Filter out common honorifics
    filtered_tokens = [t for t in tokens if t not in HONORIFICS]
    return filtered_tokens or tokens

def normalize_name(name: str) -> str:
    tokens = clean_and_tokenize(name)
    return " ".join(tokens)

def check_initials_compatibility(tokens_a: List[str], tokens_b: List[str]) -> bool:
    """
    Checks if single-letter initials in one token set are compatible with names in the other set.
    For example:
      ['t', 'k', 'amirtharaj'] vs ['thirunavukkarasu', 'kuppusamy', 'amirtharaj'] -> Compatible
    """
    if not tokens_a or not tokens_b:
        return False

    # Extract long tokens (len > 1) and single-letter tokens (len == 1)
    long_a = [t for t in tokens_a if len(t) > 1]
    single_a = [t for t in tokens_a if len(t) == 1]
    long_b = [t for t in tokens_b if len(t) > 1]
    single_b = [t for t in tokens_b if len(t) == 1]

    # At least one core long name must match well
    core_matches = 0
    for a in long_a:
        for b in long_b:
            if fuzz.ratio(a, b) >= 80:
                core_matches += 1
                break

    if core_matches == 0:
        return False

    # Check if single initials in A match first letters of tokens in B
    for init in single_a:
        matched = any(tb.startswith(init) for tb in long_b)
        if not matched:
            return False

    # Check if single initials in B match first letters of tokens in A
    for init in single_b:
        matched = any(ta.startswith(init) for ta in long_a)
        if not matched:
            return False

    return True

class NameMatcher:
    def __init__(
        self,
        pass_threshold: float = settings.NAME_MATCH_PASS_THRESHOLD,
        review_threshold: float = settings.NAME_MATCH_REVIEW_THRESHOLD
    ):
        self.pass_threshold = pass_threshold
        self.review_threshold = review_threshold

    def match(self, profile_name: str, verified_name: str) -> Dict[str, Any]:
        """
        Calculates similarity between user profile name and DigiLocker / ID verified legal name.
        Returns:
            - score (0.0 to 100.0)
            - decision: 'MATCH' | 'MANUAL_REVIEW' | 'MISMATCH'
            - details: algorithm metrics
        """
        if not profile_name or not verified_name:
            return {
                "score": 0.0,
                "decision": "MISMATCH",
                "reason": "Missing profile name or verified name"
            }

        norm_profile = normalize_name(profile_name)
        norm_verified = normalize_name(verified_name)

        tokens_profile = clean_and_tokenize(profile_name)
        tokens_verified = clean_and_tokenize(verified_name)

        # 1. Exact normalized match
        if norm_profile == norm_verified:
            return {
                "score": 100.0,
                "decision": "MATCH",
                "method": "EXACT_NORMALIZED",
                "profile_name": profile_name,
                "verified_name": verified_name
            }

        # 2. Token Sort Ratio (handles inverted order: 'Dhashyanth Nedumaran' vs 'Nedumaran Dhashyanth')
        token_sort = fuzz.token_sort_ratio(norm_profile, norm_verified)

        # 3. Token Set Ratio (handles subsets)
        token_set = fuzz.token_set_ratio(norm_profile, norm_verified)

        # 4. Partial Ratio
        partial = fuzz.partial_ratio(norm_profile, norm_verified)

        # Composite score
        base_score = max(token_sort, token_set * 0.95, partial * 0.90)

        # 5. Check initials compatibility boost
        is_initials_compatible = check_initials_compatibility(tokens_profile, tokens_verified)
        if is_initials_compatible and base_score < self.pass_threshold:
            # If initials match (e.g. 'Amirtharaj T K' vs 'T K Amirtharaj' or expansion), boost score
            base_score = max(base_score, 88.0)

        final_score = round(min(base_score, 100.0), 2)

        if final_score >= self.pass_threshold:
            decision = "MATCH"
        elif final_score >= self.review_threshold:
            decision = "MANUAL_REVIEW"
        else:
            decision = "MISMATCH"

        return {
            "score": final_score,
            "decision": decision,
            "profile_name": profile_name,
            "verified_name": verified_name,
            "token_sort_ratio": token_sort,
            "token_set_ratio": token_set,
            "initials_compatible": is_initials_compatible
        }

# Global singleton
name_matcher = NameMatcher()
