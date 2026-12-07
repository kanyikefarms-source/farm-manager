# Farm Manager
Records for goats, sheep, chicken, turkey and crops, in UGX. Owner, manager and worker logins.
Deploy: push to GitHub, create a Railway project from the repo, add PostgreSQL, set DATABASE_URL (reference the Postgres variable) and JWT_SECRET (16+ random characters, REQUIRED: the app refuses to start without it), then Generate Domain.
Updating: replace the files in GitHub with these and Railway redeploys. The database keeps all existing records; new tables and columns are added automatically.
