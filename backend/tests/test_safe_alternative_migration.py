import os
import tempfile
import unittest
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Boolean, Column, DateTime, Integer, MetaData, String, Table, create_engine, inspect
from sqlalchemy.engine import make_url

from app.database import DATABASE_PATH


class SafeAlternativeMigrationTests(unittest.TestCase):
    def test_alembic_default_database_path_is_independent_of_working_directory(self):
        config_path = Path(__file__).resolve().parents[1] / "alembic.ini"
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as temporary_directory:
            working_directories = (
                config_path.parent,
                config_path.parent.parent,
                Path(temporary_directory),
            )
            try:
                for working_directory in working_directories:
                    os.chdir(working_directory)
                    config = Config(str(config_path))
                    configured_database = Path(
                        make_url(config.get_main_option("sqlalchemy.url")).database
                    ).resolve()
                    self.assertEqual(configured_database, DATABASE_PATH.resolve())
            finally:
                os.chdir(original_directory)

    def test_upgrade_and_downgrade_preserve_existing_catalogue_table(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory) / "migration-test.db"
            engine = create_engine(f"sqlite:///{database_path.as_posix()}")
            metadata = MetaData()
            Table(
                "safe_alternatives",
                metadata,
                Column("id", Integer, primary_key=True),
                Column("category", String, nullable=False),
                Column("service_name", String, nullable=False),
                Column("domain", String, nullable=False),
                Column("source_name", String, nullable=False),
                Column("source_url", String, nullable=False),
                Column("verified_at", DateTime(timezone=True), nullable=False),
                Column("active", Boolean, nullable=False),
            )
            metadata.create_all(engine)

            config_path = Path(__file__).resolve().parents[1] / "alembic.ini"
            config = Config(str(config_path))
            config.set_main_option("sqlalchemy.url", f"sqlite:///{database_path.as_posix()}")
            command.upgrade(config, "head")

            inspector = inspect(engine)
            columns = {column["name"] for column in inspector.get_columns("safe_alternatives")}
            self.assertTrue({"reason", "approval_status", "reviewer_subject"}.issubset(columns))
            self.assertIn("safe_alternative_proposals", inspector.get_table_names())
            self.assertIn("safe_alternative_audit_log", inspector.get_table_names())
            self.assertIn(
                "uq_safe_alternative_category_domain",
                {index["name"] for index in inspector.get_indexes("safe_alternatives")},
            )

            command.downgrade(config, "base")
            inspector = inspect(engine)
            columns = {column["name"] for column in inspector.get_columns("safe_alternatives")}
            self.assertFalse({"reason", "approval_status", "reviewer_subject"}.intersection(columns))
            self.assertNotIn("safe_alternative_proposals", inspector.get_table_names())
            self.assertNotIn("safe_alternative_audit_log", inspector.get_table_names())
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
