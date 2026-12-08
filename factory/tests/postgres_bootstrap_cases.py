"""PostgreSQL bootstrap cases driven by the integration test fixture."""

from getzilla_factory.migrations import PostgresMigrator, discover_migrations


def shipped_local_bootstrap_provisions_effective_runtime_login(case, database_url):
    import psycopg
    from getzilla_factory.admin import bootstrap_local

    result = bootstrap_local(
        database_url,
        case.runtime_login,
        case.runtime_password,
        case.runtime_url,
    )
    case.assertEqual(result["database_role"], "factory_runtime")
    case.assertEqual(result["schema_version"], discover_migrations()[-1].version)
    case.assertEqual(
        PostgresMigrator(database_url).apply(
            expected_runtime_login=case.runtime_login
        ),
        (),
    )
    with psycopg.connect(case.runtime_url) as connection, connection.cursor() as cursor:
        cursor.execute("SET ROLE factory_runtime")
        cursor.execute("SELECT session_user,current_user")
        case.assertEqual(
            cursor.fetchone(), (case.runtime_login, "factory_runtime")
        )


def bootstrap_rejects_unsafe_factory_role_attributes_and_memberships(case, database_url):
    import psycopg
    from getzilla_factory.admin import BootstrapError, bootstrap_local
    from psycopg import sql

    def assert_rejected() -> None:
        with case.assertRaises(BootstrapError):
            bootstrap_local(
                database_url,
                case.runtime_login,
                case.runtime_password,
                case.runtime_url,
            )

    with case.subTest(boundary="unsafe capability attribute"):
        try:
            with psycopg.connect(database_url) as connection:
                connection.execute("ALTER ROLE factory_runtime CREATEDB")
            assert_rejected()
        finally:
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute("ALTER ROLE factory_runtime NOCREATEDB")

    with case.subTest(boundary="factory role is member of another role"):
        parent = "factory_unexpected_parent_test"
        try:
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(sql.SQL("CREATE ROLE {} NOLOGIN NOINHERIT").format(sql.Identifier(parent)))
                cursor.execute(
                    sql.SQL("GRANT {} TO factory_runtime").format(sql.Identifier(parent))
                )
            assert_rejected()
        finally:
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    sql.SQL("REVOKE {} FROM factory_runtime").format(sql.Identifier(parent))
                )
                cursor.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(parent)))

    with case.subTest(boundary="factory role has an unexpected member"):
        member = "factory_unexpected_member_test"
        try:
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(sql.SQL("CREATE ROLE {} NOLOGIN NOINHERIT").format(sql.Identifier(member)))
                cursor.execute(
                    sql.SQL("GRANT factory_runtime TO {}").format(sql.Identifier(member))
                )
            assert_rejected()
        finally:
            with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
                cursor.execute(
                    sql.SQL("REVOKE factory_runtime FROM {}").format(sql.Identifier(member))
                )
                cursor.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(member)))


def bootstrap_rejects_service_login_with_unexpected_membership(case, database_url):
    import psycopg
    from getzilla_factory.admin import BootstrapError, bootstrap_local
    from psycopg import sql

    login = case.runtime_login
    password = case.runtime_password
    unexpected_role = "factory_unexpected_service_role"
    runtime_url = case.runtime_url
    try:
        with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
            cursor.execute(
                sql.SQL("CREATE ROLE {} NOLOGIN NOINHERIT").format(sql.Identifier(unexpected_role))
            )
            cursor.execute(
                sql.SQL("GRANT {} TO {}").format(
                    sql.Identifier(unexpected_role), sql.Identifier(login)
                )
            )
        with case.assertRaises(BootstrapError):
            bootstrap_local(database_url, login, password, runtime_url)
        with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT parent.rolname
                FROM pg_auth_members membership
                JOIN pg_roles parent ON parent.oid=membership.roleid
                JOIN pg_roles member ON member.oid=membership.member
                WHERE member.rolname=%s ORDER BY parent.rolname""",
                (login,),
            )
            case.assertEqual(
                cursor.fetchall(), [("factory_runtime",), (unexpected_role,)]
            )
    finally:
        with psycopg.connect(database_url) as connection, connection.cursor() as cursor:
            cursor.execute(
                sql.SQL("REVOKE {} FROM {}").format(
                    sql.Identifier(unexpected_role), sql.Identifier(login)
                )
            )
            cursor.execute(
                sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(unexpected_role))
            )
