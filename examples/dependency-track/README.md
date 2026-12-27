# Dependency-Track and the adapter with compose

This starts Dependency-Track 5.2.3, Redis and the adapter next to a Harbor that
already runs in containers on the same host. It is for trying things out.

Read the two limits at the top of the [main README](../../README.md) first. The
adapter takes the place of Trivy for every project you switch to it.

All ports are on 127.0.0.1: the adapter on 8080, the Dependency-Track API on
8081, its web UI on 8082. Change them in `compose.yaml` if they are taken. The
Dependency-Track API may use up to 4 GB of memory and the adapter up to 2 GB.

1. Build the adapter image from the root of this repository:

   ```sh
   task image PUSH=false IMAGE_TAG=dev
   ```

2. Copy `.env.example` to `.env` and fill in everything except `DT_API_KEY`.
   Then start Dependency-Track alone:

   ```sh
   docker compose up -d dtrack-api dtrack-ui
   ```

3. Open <http://127.0.0.1:8082>. The first login is `admin` / `admin`, and
   Dependency-Track asks for a new password. Create a team with the permissions
   `BOM_UPLOAD` and `PROJECT_CREATION_UPLOAD`, create an API key for it, and put
   the key in `.env` as `DT_API_KEY`.

4. Optional: create a project in Dependency-Track with the name of your Harbor
   project, for example `library`, and no version. The adapter files its uploads
   under it. It does not create this parent itself.

5. Start the rest:

   ```sh
   docker compose up -d
   ```

6. Register the adapter in Harbor with the URL
   `http://dependencytrack-adapter:8080`, the auth type `APIKey` and your
   `ADAPTER_API_KEY`. The call is in
   [docs/INTEGRATION.md](../../docs/INTEGRATION.md#register-the-adapter).

Dependency-Track shows findings only after it has loaded its vulnerability data.
Loading NVD and OSV took about 10 minutes in our test and used 3.2 GB of disk.
