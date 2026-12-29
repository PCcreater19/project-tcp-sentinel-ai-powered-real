from datetime import datetime, timezone

from backend.services.demo_data import seed_demo_data
from database.database import Database


def main() -> None:
    """Create the local schema and seed demo records if they are absent."""

    database = Database()
    database.create_schema()

    try:
        with database.session_scope() as session:
            result = seed_demo_data(
                session,
                now=datetime.now(timezone.utc),
            )

        if result.created:
            print(
                "Demo data inserted: "
                f"{result.traffic_records} traffic records, "
                f"{result.alerts} alerts, "
                f"{result.detection_events} detection events."
            )
        else:
            print("Demo data was already seeded; no rows were added.")
    finally:
        database.close()


if __name__ == "__main__":
    main()