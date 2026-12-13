# Wristband Multi-Tenant Authentication SDK for ASP.NET

Wristband provides enterprise-ready auth that is secure by default, truly multi-tenant, and ungated for small businesses.

- Website: [Wristband Website](https://wristband.dev)
- Documentation: [Wristband Docs](https://docs.wristband.dev/)
- LLMs.txt: [Wristband LLMs.txt](https://docs.wristband.dev/llms.txt)

For detailed setup instructions and usage guidelines, visit the project's GitHub repository.

- [ASP.NET Auth SDK - GitHub](https://github.com/wristband-dev/aspnet-auth)

## Details

This SDK facilitates seamless interaction with Wristband for user authentication within multi-tenant ASP.NET Core applications. It follows OAuth 2.1 and OpenID standards and is supported for .NET 8 or later. Key functionalities encompass the following:

- Initiating a login request by redirecting to Wristband.
- Receiving callback requests from Wristband to complete a login request.
- Retrieving all necessary JWT tokens and userinfo to start an application session.
- Managing encrypted cookie-based sessions with CSRF protection.
- Protecting endpoints with authorization policies that accept a session, a JWT bearer token, or both.
- Checking for expired access tokens and refreshing them automatically, if necessary.
- Logging out a user from the application by revoking refresh tokens and redirecting to Wristband.
- Supporting tenant subdomains and tenant custom domains.

You can learn more about how authentication works in Wristband in our documentation:

- [Backend Server Integration Pattern](https://docs.wristband.dev/docs/backend-server-integration)
- [Login Workflow In Depth](https://docs.wristband.dev/docs/login-workflow)

## Questions

Reach out to the Wristband team at <support@wristband.dev> for any questions regarding this SDK.
