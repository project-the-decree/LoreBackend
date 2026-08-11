// Copyright Lukas Jech 2026. All Rights Reserved.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using LoreBackend.Auth;
using LoreBackend.Database;
using LoreBackend.Server;

namespace LoreBackend.Pages
{
	[IgnoreAntiforgeryToken]
	public class AdminModel : PageModel
	{
		readonly LoreStore _store;
		readonly GcpIamService _gcpIam;
		readonly LoreOptions _options;

		public AdminModel(LoreStore store, GcpIamService gcpIam, IOptions<LoreOptions> options)
		{
			_store = store;
			_gcpIam = gcpIam;
			_options = options.Value;
		}

		// In OIDC mode, identities and permissions come from the IdP + ACL rules, so the
		// dashboard is read-only: no local users to create and no manual grants to edit.
		public bool OidcEnabled => !string.IsNullOrEmpty(_options.Oidc.ClientId);
		public AclConfig Acl => _options.Acl;

		public List<Org> Orgs { get; private set; } = new List<Org>();
		public List<User> Users { get; private set; } = new List<User>();
		public List<Repo> Repos { get; private set; } = new List<Repo>();
		public Dictionary<long, List<Perm>> Perms { get; private set; } = new Dictionary<long, List<Perm>>();
		public List<OidcUserView> OidcUsers { get; private set; } = new List<OidcUserView>();
		public List<ApiKey> ApiKeys { get; private set; } = new List<ApiKey>();

		// Carries a freshly generated API token to the redirected page so it can be shown once.
		[TempData]
		public string? NewApiKey { get; set; }

		public IReadOnlyList<string> AllPerms => LoreStore.AllPerms;
		public IEnumerable<User> Members => Users.Where(u => !u.IsAdmin);
		public string RepoName(string loreId) => Repos.FirstOrDefault(r => r.LoreId == loreId)?.Name ?? loreId;

		// Human label for a grant's resource: the wildcard, or the repo name behind urc-<id>.
		public string ResourceLabel(string resourceId)
		{
			if (resourceId == "urc-*")
			{
				return "all repositories";
			}

			string loreId = resourceId.StartsWith("urc-", StringComparison.Ordinal) ? resourceId.Substring(4) : resourceId;
			return RepoName(loreId);
		}

		// Claim types referenced by ACL entries - the ones worth showing per identity.
		public HashSet<string> RelevantClaimTypes => Acl.Entries
			.Select(e => e.Claim.Type)
			.ToHashSet(StringComparer.OrdinalIgnoreCase);

		public record OidcUserView(OidcIdentity Identity, List<ResourceGrant> Grants);

		public IActionResult OnGet()
		{
			IActionResult? denied = AuthorizeView();
			if (denied != null)
			{
				return denied;
			}
			Load();
			return Page();
		}

		public IActionResult OnPostOrg(string slug, string? name)
		{
			IActionResult? guard = RequireEditable();
			if (guard != null)
			{
				return guard;
			}
			_store.CreateOrg(slug, name);
			return RedirectToPage();
		}

		public IActionResult OnPostUser(string username, string password, long[]? orgIds, string? isAdmin)
		{
			IActionResult? guard = RequireEditable();
			if (guard != null)
			{
				return guard;
			}
			_store.CreateUser(username, password, orgIds ?? Array.Empty<long>(), isAdmin == "1");
			return RedirectToPage();
		}

		public IActionResult OnPostUserOrgs(long userId, long[]? orgIds)
		{
			IActionResult? guard = RequireEditable();
			if (guard != null)
			{
				return guard;
			}
			_store.SetUserOrgs(userId, orgIds ?? Array.Empty<long>());
			return RedirectToPage();
		}

		public IActionResult OnPostDeleteUser(long id)
		{
			IActionResult? guard = RequireEditable();
			if (guard != null)
			{
				return guard;
			}
			_store.DeleteUser(id);
			return RedirectToPage();
		}

		public IActionResult OnPostPerm(long userId, string repo, string[]? perm)
		{
			IActionResult? guard = RequireEditable();
			if (guard != null)
			{
				return guard;
			}
			_store.SetPerm(userId, repo, perm ?? Array.Empty<string>());
			return RedirectToPage();
		}

		public IActionResult OnPostCreateToken(long userId, string? name)
		{
			IActionResult? denied = RequireAdmin();
			if (denied != null)
			{
				return denied;
			}
			NewApiKey = _store.CreateApiKey(userId, string.IsNullOrWhiteSpace(name) ? "token" : name.Trim());
			return RedirectToPage();
		}

		public IActionResult OnPostDeleteToken(long id)
		{
			IActionResult? denied = RequireAdmin();
			if (denied != null)
			{
				return denied;
			}
			_store.DeleteApiKey(id);
			return RedirectToPage();
		}

		void Load()
		{
			Orgs = _store.ListOrgs();
			Users = _store.ListUsers();
			Repos = _store.ListRepos();
			Perms = Users.ToDictionary(u => u.Id, u => _store.GetPerms(u.Id));
			ApiKeys = _store.ListApiKeys();

			if (OidcEnabled)
			{
				OidcUsers = _store.ListIdentities()
					.Select(identity =>
					{
						User? user = _store.GetUser(identity.Username);
						List<ResourceGrant> grants = user != null ? _store.ResourcesForUser(user) : new List<ResourceGrant>();
						return new OidcUserView(identity, grants);
					})
					.ToList();
			}
		}

		// Authorize viewing the dashboard. OIDC mode: require a signed-in OIDC user holding the
		// configured admin claim (challenge if not signed in). Local mode: Basic auth.
		IActionResult? AuthorizeView()
		{
			if (!OidcEnabled)
			{
				return RequireAdmin();
			}

			if (!(User.Identity?.IsAuthenticated ?? false))
			{
				return Challenge(new AuthenticationProperties { RedirectUri = "/admin" }, OpenIdConnectDefaults.AuthenticationScheme);
			}

			return IsOidcAdmin()
				? null
				: new ContentResult { StatusCode = 403, Content = "Forbidden: dashboard access requires the admin role." };
		}

		// True if the signed-in OIDC user holds the configured admin claim (type case-insensitive,
		// value exact - same as the ACL), or if their email is bound to one of the configured
		// GcpIam.AllowedRoles.AdminRoles on the GCP project. Unconfigured claim type fails closed
		// on the claim check alone.
		bool IsOidcAdmin()
		{
			AclClaim admin = _options.Oidc.AdminClaim;
			bool claimAdmin = !string.IsNullOrEmpty(admin.Type) && User.Claims.Any(c =>
				string.Equals(c.Type, admin.Type, StringComparison.OrdinalIgnoreCase) &&
				string.Equals(c.Value, admin.Value, StringComparison.Ordinal));

			if (claimAdmin)
			{
				return true;
			}

			string? email = User.Claims.FirstOrDefault(c => string.Equals(c.Type, "preferred_username", StringComparison.OrdinalIgnoreCase))?.Value
				?? User.Claims.FirstOrDefault(c => string.Equals(c.Type, "email", StringComparison.OrdinalIgnoreCase))?.Value;

			return _gcpIam.Resolve(email) == GcpIamService.GcpAccessLevel.Admin;
		}

		// Mutating handlers: read-only (403) in OIDC mode; Basic-auth admin in local mode.
		IActionResult? RequireEditable()
		{
			return OidcEnabled
				? new ContentResult { StatusCode = 403, Content = "Read-only: OIDC user permissions are managed by the ACL rules." }
				: RequireAdmin();
		}

		IActionResult? RequireAdmin()
		{
			string? authorization = Request.Headers.Authorization;
			if (authorization != null && authorization.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
			{
				string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(authorization.Substring(6)));
				int separator = decoded.IndexOf(':');
				if (separator >= 0)
				{
					User? user = _store.GetUser(decoded.Substring(0, separator));
					if (user != null && user.IsAdmin && LoreStore.VerifyPassword(decoded.Substring(separator + 1), user.PasswordHash))
					{
						return null;
					}
				}
			}
			Response.Headers.WWWAuthenticate = "Basic realm=\"Lore Admin\"";
			return new ContentResult { StatusCode = 401, Content = "Auth required" };
		}
	}
}
