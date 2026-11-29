"""
Testy jednostkowe klasy ``project.books.models.Book``.
"""

import datetime
import uuid

import pytest
from sqlalchemy import inspect

from project import app, db
from project.books.models import Book

CURRENT_YEAR = datetime.date.today().year
INVALID = (ValueError, TypeError)

VALID_DATA = {
    "name": "Lalka",
    "author": "Bolesław Prus",
    "year_published": 1890,
    "book_type": "2days",
    "status": "available",
}


def make_book(**overrides):
    """Tworzy Book z poprawnymi danymi, nadpisując wskazane pola."""
    return Book(**{**VALID_DATA, **overrides})


@pytest.fixture
def session():
    """Sesja bazy danych; zmiany są wycofywane po teście."""
    with app.app_context():
        db.create_all()
        yield db.session
        db.session.rollback()
        db.session.remove()


# ---------------------------------------------------------------------------
# 1. Testy poprawnych danych
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name, author, year, book_type, status", [
    ("Lalka", "Bolesław Prus", 1890, "2days", "available"),
    ("Pan Tadeusz", "Adam Mickiewicz", 1834, "5days", "borrowed"),
    ("Harry Potter and the Philosopher's Stone", "J.K. Rowling", 1997, "10days", "available"),
])
def test_valid_data(name, author, year, book_type, status):
    book = Book(name, author, year, book_type, status)
    assert (book.name, book.author, book.year_published, book.book_type, book.status) == \
           (name, author, year, book_type, status)


def test_default_status_is_available():
    assert Book("Lalka", "Bolesław Prus", 1890, "2days").status == "available"


def test_valid_book_is_saved_and_read_from_database(session):
    name = f"Test {uuid.uuid4().hex[:8]}"
    session.add(make_book(name=name))
    session.flush()
    assert Book.query.filter_by(name=name).one().author == "Bolesław Prus"


# ---------------------------------------------------------------------------
# 2. Testy warunków brzegowych
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("field, value", [
    ("name", "a"),               # minimalna długość
    ("name", "a" * 64),          # maksymalna długość
    ("author", "a" * 64),
    ("year_published", 1),
    ("year_published", CURRENT_YEAR),
])
def test_boundary_values_are_accepted(field, value):
    assert getattr(make_book(**{field: value}), field) == value


@pytest.mark.parametrize("field, value", [
    ("name", "a" * 65),          # o 1 znak za dużo
    ("author", "a" * 65),
    ("year_published", 0),
    ("year_published", CURRENT_YEAR + 1),
])
def test_values_just_outside_boundary_are_rejected(field, value):
    with pytest.raises(INVALID):
        make_book(**{field: value})


# ---------------------------------------------------------------------------
# 3. Testy niepoprawnych danych
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("field, value", [
    ("name", None),
    ("name", ""),
    ("name", "   "),
    ("name", 123),
    ("author", "Prus@example.com"),
    ("year_published", "1890"),
    ("year_published", True),
    ("book_type", "powieść"),
    ("status", "dostępna"),
])
def test_invalid_data_is_rejected(field, value):
    with pytest.raises(INVALID):
        make_book(**{field: value})


# ---------------------------------------------------------------------------
# 4. Testy wstrzyknięcia kodu SQL
# ---------------------------------------------------------------------------
SQL_PAYLOADS = [
    "'; DROP TABLE books; --",
    "' OR '1'='1",
    "' UNION SELECT * FROM books --",
]


@pytest.mark.parametrize("payload", SQL_PAYLOADS)
def test_sql_injection_is_rejected(payload):
    with pytest.raises(INVALID):
        make_book(name=payload)


def test_sql_injection_in_query_does_not_leak_or_destroy_data(session):
    session.add(make_book(name=f"Test {uuid.uuid4().hex[:8]}"))
    session.flush()
    count_before = Book.query.count()

    for payload in SQL_PAYLOADS:
        assert Book.query.filter_by(name=payload).all() == []

    assert inspect(db.engine).has_table("books")
    assert Book.query.count() == count_before


# ---------------------------------------------------------------------------
# 5. Testy wstrzyknięcia kodu JavaScript (XSS)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("field, payload", [
    ("name", "<script>alert('XSS')</script>"),
    ("name", "<img src=x onerror=alert(1)>"),
    ("name", "javascript:alert(1)"),
    ("author", "<script>alert(document.cookie)</script>"),
])
def test_javascript_injection_is_rejected(field, payload):
    with pytest.raises(INVALID):
        make_book(**{field: payload})


# ---------------------------------------------------------------------------
# 6. Testy ekstremalne
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["name", "author"])
def test_ten_million_characters_is_rejected(field):
    with pytest.raises(INVALID):
        make_book(**{field: "A" * 10_000_000})


def test_extremely_large_year_is_rejected():
    with pytest.raises(INVALID):
        make_book(year_published=10 ** 100)


def test_extremely_large_year_cannot_be_saved_to_database(session):
    with pytest.raises(Exception):
        session.add(make_book(name=f"Test {uuid.uuid4().hex[:8]}", year_published=10 ** 100))
        session.flush()
