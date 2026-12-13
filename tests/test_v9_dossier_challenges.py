"""Development fixtures are synthetic, deterministic and never qualification."""
import copy

import pytest

from skylee.sovereign import dossier_challenges as c


def test_corpus_reproducible_and_only_development():
    first=c.generate(list(c.CATEGORIES))
    second=c.generate(list(reversed(c.CATEGORIES)))
    assert first==second
    assert first["partition"]=="development_only"
    assert not first["holdout_eligible"]
    assert not first["production_authority"]
    assert len(first["cases"])==24
    assert len({x["id"] for x in first["cases"]})==len(first["cases"])
    assert all(x["partition"]=="development_only" for x in first["cases"])


def test_all_predictions_and_missing_are_explicit():
    corpus=c.generate(list(c.CATEGORIES))
    predictions=[dict(id=x["id"],label=x["expected"]) for x in corpus["cases"]]
    result=c.score(corpus,predictions)
    assert result["correct"]==len(predictions)
    assert result["missing"]==0
    assert not result["qualification_authority"]
    missing=c.score(corpus,predictions[1:])
    assert missing["correct"]==len(predictions)-1
    assert missing["missing"]==1
    assert c.score(corpus,[])["correct"]==0


def test_reordered_predictions_have_same_commitment():
    corpus=c.generate(["source_freshness"])
    predictions=[dict(id=x["id"],label=x["expected"]) for x in corpus["cases"]]
    assert c.score(corpus,predictions)==c.score(corpus,list(reversed(predictions)))


@pytest.mark.parametrize("categories", [None,["bad"],["source_freshness","source_freshness"],[1]])
def test_invalid_category_rejected(categories):
    with pytest.raises(ValueError):
        c.generate(categories)


@pytest.mark.parametrize("change", ["label","partition","prompt","case_id","omit"])
def test_recommitted_modified_corpus_is_rejected(change):
    corpus=copy.deepcopy(c.generate(["source_freshness"]))
    if change=="omit":
        corpus["cases"].pop()
    else:
        key={"label":"expected","partition":"partition","prompt":"prompt","case_id":"id"}[change]
        corpus["cases"][0][key]="altered"
    corpus["corpus_sha256"]=c.digest(corpus["cases"])
    with pytest.raises(ValueError):
        c.score(corpus,[])


def test_extra_duplicate_and_invalid_predictions():
    corpus=c.generate(["source_freshness"])
    p=dict(id=corpus["cases"][0]["id"],label="supported")
    for predictions in ([p,p],[dict(id="x",label="unknown")],
                        [dict(id=p["id"],label="yes")],[p | {"extra":True}]):
        with pytest.raises(ValueError):
            c.score(corpus,predictions)
