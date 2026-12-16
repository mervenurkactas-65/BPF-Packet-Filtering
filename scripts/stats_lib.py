"""Saf istatistik işlevleri (veri yükleme veya dosya erişimi yok).

Tüm karşılaştırmalar BAĞIMSIZ örneklemlidir: koşu sırası rastgele olduğundan
koşular eşleştirilmiş değildir.
"""
import math

import numpy as np
from scipy import stats


def _clean(x):
    x = np.asarray(x, dtype=float)
    return x[~np.isnan(x)]


def welch(a, b, conf=0.95):
    """Welch t-testi ve ortalama farkı (a - b) için güven aralığı."""
    a, b = _clean(a), _clean(b)
    n1, n2 = len(a), len(b)
    out = dict(n_a=n1, n_b=n2, mean_a=float("nan"), mean_b=float("nan"), diff=float("nan"),
               se=float("nan"), df=float("nan"), t=float("nan"), p=float("nan"),
               ci_lo=float("nan"), ci_hi=float("nan"))
    if n1 < 2 or n2 < 2:
        return out
    m1, m2 = a.mean(), b.mean()
    v1, v2 = a.var(ddof=1), b.var(ddof=1)
    se = math.sqrt(v1 / n1 + v2 / n2)
    out.update(mean_a=m1, mean_b=m2, diff=m1 - m2, se=se)
    if se == 0:
        out.update(p=1.0 if m1 == m2 else 0.0, ci_lo=m1 - m2, ci_hi=m1 - m2)
        return out
    df = se ** 4 / ((v1 / n1) ** 2 / (n1 - 1) + (v2 / n2) ** 2 / (n2 - 1))
    t = (m1 - m2) / se
    p = 2 * stats.t.sf(abs(t), df)
    q = stats.t.ppf(0.5 + conf / 2, df)
    out.update(df=df, t=t, p=p, ci_lo=(m1 - m2) - q * se, ci_hi=(m1 - m2) + q * se)
    return out


def mann_whitney(a, b):
    """İki yönlü Mann-Whitney U p-değeri (normal varsayımı gerektirmez)."""
    a, b = _clean(a), _clean(b)
    if len(a) < 2 or len(b) < 2:
        return float("nan")
    try:
        return float(stats.mannwhitneyu(a, b, alternative="two-sided").pvalue)
    except ValueError:  # tüm değerler aynı
        return 1.0


def hedges_g(a, b, conf=0.95):
    """Hedges g (küçük örneklem düzeltmeli standartlaştırılmış fark) ve yaklaşık GA."""
    a, b = _clean(a), _clean(b)
    n1, n2 = len(a), len(b)
    if n1 < 2 or n2 < 2:
        return float("nan"), float("nan"), float("nan")
    sp = math.sqrt(((n1 - 1) * a.var(ddof=1) + (n2 - 1) * b.var(ddof=1)) / (n1 + n2 - 2))
    if sp == 0:
        return float("nan"), float("nan"), float("nan")
    d = (a.mean() - b.mean()) / sp
    j = 1 - 3 / (4 * (n1 + n2) - 9)
    g = j * d
    var_d = (n1 + n2) / (n1 * n2) + d ** 2 / (2 * (n1 + n2))
    se = j * math.sqrt(var_d)
    z = stats.norm.ppf(0.5 + conf / 2)
    return g, g - z * se, g + z * se


def reduction_ci(a, b, n_boot=10000, seed=0, conf=0.95):
    """Yüzde azalma = (1 - ort(a)/ort(b)) x 100 ve bootstrap yüzdelik GA.

    Her grup bağımsız yeniden örneklenir. b referanstır (daha çok CPU beklenen yöntem).
    """
    a, b = _clean(a), _clean(b)
    if len(a) < 2 or len(b) < 2 or b.mean() == 0:
        return float("nan"), float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    ma = rng.choice(a, size=(n_boot, len(a))).mean(axis=1)
    mb = rng.choice(b, size=(n_boot, len(b))).mean(axis=1)
    red = (1 - ma / mb) * 100
    lo, hi = np.percentile(red, [(1 - conf) / 2 * 100, (1 + conf) / 2 * 100])
    return (1 - a.mean() / b.mean()) * 100, float(lo), float(hi)


def pooled_reduction_ci(pairs, n_boot=10000, seed=0, conf=0.95):
    """Birden çok profil için ORTALAMA yüzde azalma (profiller eşit ağırlıklı) ve GA.

    pairs: [(a_values, b_values), ...] her profil için. Profiller içinde bağımsız bootstrap.
    """
    pairs = [(_clean(a), _clean(b)) for a, b in pairs]
    pairs = [(a, b) for a, b in pairs if len(a) >= 2 and len(b) >= 2 and b.mean() != 0]
    if not pairs:
        return float("nan"), float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    point = np.mean([(1 - a.mean() / b.mean()) * 100 for a, b in pairs])
    boots = np.zeros(n_boot)
    for a, b in pairs:
        ma = rng.choice(a, size=(n_boot, len(a))).mean(axis=1)
        mb = rng.choice(b, size=(n_boot, len(b))).mean(axis=1)
        boots += (1 - ma / mb) * 100
    boots /= len(pairs)
    lo, hi = np.percentile(boots, [(1 - conf) / 2 * 100, (1 + conf) / 2 * 100])
    return float(point), float(lo), float(hi)


def ratio_of_ratios_ci(a1, b1, a2, b2, n_boot=10000, seed=0, conf=0.95):
    """Etkileşim: (ort(a1)/ort(b1)) / (ort(a2)/ort(b2)) ve bootstrap GA. 1 = etkileşim yok."""
    arrs = [_clean(x) for x in (a1, b1, a2, b2)]
    if any(len(x) < 2 or x.mean() == 0 for x in arrs):
        return float("nan"), float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    m = [rng.choice(x, size=(n_boot, len(x))).mean(axis=1) for x in arrs]
    boots = (m[0] / m[1]) / (m[2] / m[3])
    point = (arrs[0].mean() / arrs[1].mean()) / (arrs[2].mean() / arrs[3].mean())
    lo, hi = np.percentile(boots, [(1 - conf) / 2 * 100, (1 + conf) / 2 * 100])
    return float(point), float(lo), float(hi)


def tost_welch(a, b, margin_abs):
    """TOST (iki tek yönlü test), Welch df'li. H0: |ort(a) - ort(b)| >= margin_abs.

    Döner: (p, fark). p < alfa ise fark ±margin içinde, yani eşdeğerdir.
    """
    a, b = _clean(a), _clean(b)
    if len(a) < 2 or len(b) < 2 or margin_abs <= 0:
        return float("nan"), float("nan")
    diff = a.mean() - b.mean()
    v1, v2 = a.var(ddof=1), b.var(ddof=1)
    se = math.sqrt(v1 / len(a) + v2 / len(b))
    if se == 0:
        return (0.0 if abs(diff) < margin_abs else 1.0), diff
    df = se ** 4 / ((v1 / len(a)) ** 2 / (len(a) - 1) + (v2 / len(b)) ** 2 / (len(b) - 1))
    p_lower = stats.t.sf((diff + margin_abs) / se, df)   # H0: diff <= -margin
    p_upper = stats.t.cdf((diff - margin_abs) / se, df)  # H0: diff >= +margin
    return float(max(p_lower, p_upper)), diff


def holm(pvalues):
    """Holm-Bonferroni düzeltmeli p-değerleri (NaN olanlar atlanır, NaN kalır)."""
    p = np.asarray(pvalues, dtype=float)
    out = np.full_like(p, np.nan)
    idx = np.where(~np.isnan(p))[0]
    if len(idx) == 0:
        return out
    order = idx[np.argsort(p[idx])]
    m = len(order)
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, (m - rank) * p[i])
        out[i] = min(1.0, running)
    return out


def linreg(x, y, conf=0.95):
    """Basit doğrusal regresyon: eğim, kesişim, R², GA'lar, kalıntılar."""
    x, y = np.asarray(x, dtype=float), np.asarray(y, dtype=float)
    ok = ~(np.isnan(x) | np.isnan(y))
    x, y = x[ok], y[ok]
    n = len(x)
    if n < 3 or np.ptp(x) == 0:
        return None
    r = stats.linregress(x, y)
    q = stats.t.ppf(0.5 + conf / 2, n - 2)
    fitted = r.intercept + r.slope * x
    return dict(n=n, slope=r.slope, slope_lo=r.slope - q * r.stderr,
                slope_hi=r.slope + q * r.stderr, intercept=r.intercept,
                intercept_lo=r.intercept - q * r.intercept_stderr,
                intercept_hi=r.intercept + q * r.intercept_stderr,
                r2=r.rvalue ** 2, p=r.pvalue, fitted=fitted, resid=y - fitted)
