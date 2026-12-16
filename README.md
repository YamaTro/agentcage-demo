# AgentCage Vercel fallback

Use this package to deploy AgentCage if the primary Deployxa account is still pending. One Vercel Python Function loads the FastAPI app and serves both the built UI and the scan API. [Vercel Python Functions](https://vercel.com/docs/functions/runtimes/python/api-directory)

## A. Vercel dashboard

The fallback directory is currently absent from the public repo. Dashboard import requires a commit and push first. Muse and the owner decide whether to publish it.

1. After the package is committed and pushed, import the repo in the Vercel dashboard. [YamaTro/agentcage](https://github.com/YamaTro/agentcage)
2. Set **Root Directory** to `deploy-fallback/vercel` if that directory exists on the branch you import.
3. Select **Other** as the framework preset. Leave the build command blank and the environment variable list empty.
4. Deploy. [Vercel Git deployments](https://vercel.com/docs/git)

## B. Vercel CLI

The account owner signs in with `vercel login`. From the workspace root, run the command below. The CLI uploads the local package, so a repo commit is optional. [Vercel CLI deployment](https://vercel.com/docs/cli/deploy)

```sh
cd deploy-fallback/vercel && vercel --prod
```

## Runtime constraints

- **Bundle size.** The local package is about 0.45 MB including the built UI, within the initial 0.7 MB estimate. Vercel's standard Python limit is 500 MB uncompressed, including installed dependencies. The frontend bundle embeds the presets, so the examples directory is only needed for local verification. [Vercel Python bundle limits](https://vercel.com/docs/functions/runtimes/python#controlling-what-gets-bundled)
- **Cold starts.** The first request to a new function instance can take longer while Python initializes the app. [Vercel Function runtimes](https://vercel.com/docs/functions/runtimes)
- **Read-only filesystem.** The app reads the bundled UI and runs scans in memory without writing files. [Vercel filesystem support](https://vercel.com/docs/functions/runtimes#file-system-support)
- **Request limits.** Vercel's default request body limit is 4.5 MB for the entire JSON request. AgentCage separately caps the combined UTF-8 source contents at 2 MB. JSON encoding and metadata also count toward Vercel's limit. [Vercel request body limit](https://vercel.com/docs/functions/limitations#request-body-size)
- **GitHub URL scans.** These scans use `httpx` over outbound HTTPS, which Vercel Functions allow. [Vercel Functions](https://vercel.com/docs/functions)

## Hosting comparison

| Platform | Setup and constraints |
| --- | --- |
| Deployxa (primary) | The owner signs up and deploys from the Git URL. Deployxa detects the Dockerfile and offers 512 MB RAM on the free plan. [Deployxa quickstart](https://deployxa.com/docs/quickstart) |
| Vercel (this package) | The owner may be able to use an existing account. The API and UI run in one serverless Python Function. [Vercel Python Functions](https://vercel.com/docs/functions/runtimes/python/api-directory) |
| Hugging Face Spaces | Create a Hugging Face account and a Docker SDK Space. Set `sdk: docker` and `app_port: 8000` in the Space README's YAML header. The existing Dockerfile can be reused as-is with the full AgentCage repo as the build context. It exposes port `8000` and runs `uvicorn agentcage.server:app --host 0.0.0.0 --port 8000`. [Docker Spaces](https://huggingface.co/docs/hub/spaces-sdks-docker) |
| Render free | Create a Render account and deploy the Dockerfile as a free web service through the dashboard or a `render.yaml` Blueprint. The free instance spins down after 15 minutes without inbound traffic. [Render Docker](https://render.com/docs/docker), [Render free instances](https://render.com/docs/free#spinning-down-on-idle) |
