# Console

React, TypeScript, Tailwind. Every screen of the product. Open this folder in VS Code. The services are in `aegis-one-backend`, the folder next to it.

On Windows, `start-demo.cmd` shows the console on sample data. The real thing starts with `start.cmd` in `aegis-one-backend`.

```bash
npm ci
npm run demo -- --port 5188  # http://localhost:5188 on sample data, no server needed
npm test           # logic and components
npm run e2e        # real browser: accessibility, phone width, main tasks
npm run dev        # against the Java service on port 8080
npm run e2e:stack  # real browser against all real services, after npm run build and mvn package
```

`src/demo/` stands in for the Java service in demo builds, with the same paths, permissions and shapes. A normal build does not contain it.

`contracts/scoring_cases.json` is a copy from the backend, so both calculate the same score. The CI compares the two.
