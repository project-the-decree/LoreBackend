// Copyright Lukas Jech 2026. All Rights Reserved.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Apis.Auth.OAuth2;
using Google.Cloud.Iam.V1;
using Google.Cloud.ResourceManager.V3;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using LoreBackend.Server;

namespace LoreBackend.Auth
{
    /// <summary>
    /// Grants read/write/admin permissions based on a user's IAM role membership on a configured
    /// GCP project. A background loop polls the project's IAM policy (direct <c>user:&lt;email&gt;</c>
    /// bindings only, no Google Group expansion) into an in-memory cache; permission checks read
    /// the cache synchronously so request-path code (<see cref="LoreBackend.Database.LoreStore"/>,
    /// the admin dashboard) never blocks on a live GCP call.
    /// </summary>
    /// <remarks>
    /// All settings under <see cref="GcpIamOptions"/> are read live via <see cref="IOptionsMonitor{TOptions}"/>
    /// on every poll, so editing <c>Lore:GcpIam</c> in appsettings.*.json - including enabling or
    /// disabling the feature, changing the target project, or swapping credentials - takes effect
    /// without restarting the process. A config change also wakes the poll loop immediately rather
    /// than waiting out the previous <see cref="GcpIamOptions.PollIntervalSeconds"/>.
    /// </remarks>
    public class GcpIamService : BackgroundService
    {
        /// <summary>
        /// Permission tier granted by GCP project membership, lowest to highest.
        /// </summary>
        public enum GcpAccessLevel
        {
            /// <summary>The user is not a member, or holds no configured role.</summary>
            None,

            /// <summary>Read-only access.</summary>
            View,

            /// <summary>Read + write access.</summary>
            Edit,

            /// <summary>Read + write + admin access.</summary>
            Admin,
        }

        readonly IOptionsMonitor<LoreOptions> _options;
        readonly ILogger<GcpIamService> _logger;
        readonly IDisposable? _changeSubscription;

        // Bumped by the OnChange subscription; compared against a snapshot to wake the poll loop
        // early. long rather than int so Interlocked.Read is available for a torn-read-free check.
        long _changeVersion;

        // Only ever touched from within Poll (the single background loop thread), so no locking
        // is needed. Rebuilt when CredentialsPath changes; ProjectId doesn't require a rebuild
        // since it's passed as a per-call resource path, not baked into the client.
        ProjectsClient? _client;
        string _clientCredentialsPath = "";

        // Swapped by reference on each successful poll; a failed poll keeps the previous snapshot.
        volatile Dictionary<string, HashSet<string>> _rolesByEmail = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

        // The current GcpIam config, re-read from IOptionsMonitor on every access.
        GcpIamOptions Current => _options.CurrentValue.GcpIam;

        /// <summary>
        /// <see langword="true"/> when <see cref="GcpIamOptions.ProjectId"/> is currently
        /// configured and the feature is active; <see langword="false"/> when disabled (the
        /// default). Evaluated live, so this can change at runtime as appsettings.*.json is edited.
        /// </summary>
        public bool IsConfigured => !string.IsNullOrEmpty(Current.ProjectId);

        /// <summary>
        /// Subscribes to configuration changes so the poll loop can react to them; the GCP client
        /// itself is built lazily on first use (see <see cref="GetClient"/>).
        /// </summary>
        /// <param name="options">Live view of <see cref="LoreOptions"/>; only <see cref="LoreOptions.GcpIam"/> is used.</param>
        /// <param name="logger">Logger used to report poll successes and failures.</param>
        public GcpIamService(IOptionsMonitor<LoreOptions> options, ILogger<GcpIamService> logger)
        {
            _options = options;
            _logger = logger;
            _changeSubscription = options.OnChange(_ => Interlocked.Increment(ref _changeVersion));
        }

        /// <summary>
        /// Runs the IAM policy poll loop for the lifetime of the host, skipping polls while the
        /// feature is disabled (see <see cref="IsConfigured"/>) so it can be enabled later without
        /// a restart.
        /// </summary>
        /// <param name="stoppingToken">Signaled when the host is shutting down.</param>
        /// <returns>A task that completes when <paramref name="stoppingToken"/> is cancelled.</returns>
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                if (IsConfigured)
                {
                    await Poll(stoppingToken);
                }

                try
                {
                    await WaitForNextPollAsync(stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }

        /// <summary>
        /// Sleeps out the configured poll interval in short ticks, waking early if a config change
        /// is observed - this is what lets appsettings.*.json edits take effect without waiting out
        /// the old interval.
        /// </summary>
        /// <param name="stoppingToken">Signaled when the host is shutting down.</param>
        /// <returns>A task that completes at the next poll deadline, on an observed config change, or when <paramref name="stoppingToken"/> is cancelled.</returns>
        async Task WaitForNextPollAsync(CancellationToken stoppingToken)
        {
            long changeVersionAtStart = Interlocked.Read(ref _changeVersion);
            DateTime deadlineUtc = DateTime.UtcNow + TimeSpan.FromSeconds(Math.Max(1, Current.PollIntervalSeconds));
            TimeSpan tick = TimeSpan.FromSeconds(1);

            while (DateTime.UtcNow < deadlineUtc && Interlocked.Read(ref _changeVersion) == changeVersionAtStart)
            {
                await Task.Delay(tick, stoppingToken);
            }
        }

        /// <summary>
        /// Returns the IAM client, building or rebuilding it if this is the first call or
        /// <see cref="GcpIamOptions.CredentialsPath"/> has changed since the client was last built.
        /// </summary>
        /// <returns>A client authenticated per the current <see cref="GcpIamOptions.CredentialsPath"/> (or Application Default Credentials when empty).</returns>
        /// <exception cref="InvalidOperationException">
        /// Thrown by the underlying Google client library if <see cref="GcpIamOptions.CredentialsPath"/>
        /// is set but does not point at a valid, recognized service account credential file.
        /// </exception>
        ProjectsClient GetClient()
        {
            string credentialsPath = Current.CredentialsPath;
            if (_client != null && credentialsPath == _clientCredentialsPath)
            {
                return _client;
            }

            ProjectsClientBuilder builder = new ProjectsClientBuilder();
            if (!string.IsNullOrEmpty(credentialsPath))
            {
                // CredentialFactory + ToGoogleCredential() rather than the simpler
                // GoogleCredential.FromFile/builder.CredentialsPath - both are obsolete upstream.
                // Leaving GoogleCredential unset (the common case) falls back to ADC automatically.
                builder.GoogleCredential = CredentialFactory.FromFile<ServiceAccountCredential>(credentialsPath).ToGoogleCredential();
            }

            _client = builder.Build();
            _clientCredentialsPath = credentialsPath;
            return _client;
        }

        /// <summary>
        /// Fetches the project's current IAM policy and rebuilds <see cref="_rolesByEmail"/> from
        /// its direct <c>user:</c> bindings. Never throws: failures (including a client build
        /// failure from a bad <see cref="GcpIamOptions.CredentialsPath"/>) are logged and swallowed
        /// so a transient GCP outage or a bad config edit cannot crash the service or wipe a
        /// previously-good cache - the next poll retries automatically, including after the config
        /// is fixed.
        /// </summary>
        /// <param name="cancellationToken">Cancellation token for the underlying GCP API call.</param>
        /// <returns>A task that completes when the poll attempt (success or failure) finishes.</returns>
        async Task Poll(CancellationToken cancellationToken)
        {
            string projectId = Current.ProjectId;
            try
            {
                ProjectsClient client = GetClient();
                Policy policy = await client.GetIamPolicyAsync($"projects/{projectId}", cancellationToken);
                Dictionary<string, HashSet<string>> roles = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

                foreach (Binding binding in policy.Bindings)
                {
                    foreach (string member in binding.Members)
                    {
                        if (!member.StartsWith("user:", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        string email = member.Substring("user:".Length);
                        if (!roles.TryGetValue(email, out HashSet<string>? memberRoles))
                        {
                            memberRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                            roles[email] = memberRoles;
                        }

                        memberRoles.Add(binding.Role);
                    }
                }

                _rolesByEmail = roles;
                _logger.LogInformation("gcp iam policy refreshed for project {Project}: {Count} members", projectId, roles.Count);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "failed to refresh gcp iam policy for project {Project}, keeping previous snapshot", projectId);
            }
        }

        /// <summary>
        /// Resolves the highest permission tier the given email holds, based on the last
        /// successful IAM policy poll and the current <see cref="GcpIamOptions.AllowedRoles"/>.
        /// </summary>
        /// <param name="email">The user's email address, as captured from the OIDC identity. May be <see langword="null"/> or empty.</param>
        /// <returns>
        /// <see cref="GcpAccessLevel.None"/> if the feature is disabled, <paramref name="email"/>
        /// is empty, the email is not a project member, or it holds no configured role; otherwise
        /// the highest tier (<see cref="GcpAccessLevel.Admin"/> &gt; <see cref="GcpAccessLevel.Edit"/> &gt;
        /// <see cref="GcpAccessLevel.View"/>) whose role list the member's roles overlap.
        /// </returns>
        public GcpAccessLevel Resolve(string? email)
        {
            if (!IsConfigured || string.IsNullOrEmpty(email))
            {
                return GcpAccessLevel.None;
            }

            if (!_rolesByEmail.TryGetValue(email, out HashSet<string>? roles))
            {
                return GcpAccessLevel.None;
            }

            GcpAllowedRoles allowedRoles = Current.AllowedRoles;
            if (roles.Overlaps(allowedRoles.AdminRoles))
            {
                return GcpAccessLevel.Admin;
            }

            if (roles.Overlaps(allowedRoles.EditRoles))
            {
                return GcpAccessLevel.Edit;
            }

            if (roles.Overlaps(allowedRoles.ViewRoles))
            {
                return GcpAccessLevel.View;
            }

            return GcpAccessLevel.None;
        }

        /// <summary>
        /// Maps a permission tier to its Lore permission strings. Tiers are hierarchical: admin
        /// grants the full permission set (matching the <c>lore_admin</c> ACL profile), edit
        /// implies write+read.
        /// </summary>
        /// <param name="level">The access level to convert.</param>
        /// <returns>
        /// <see cref="LoreBackend.Database.LoreStore.AllPerms"/> for <see cref="GcpAccessLevel.Admin"/>,
        /// <c>["read","write"]</c> for <see cref="GcpAccessLevel.Edit"/>,
        /// <c>["read"]</c> for <see cref="GcpAccessLevel.View"/>, or an empty array for
        /// <see cref="GcpAccessLevel.None"/>.
        /// </returns>
        public static string[] ToPermissions(GcpAccessLevel level)
        {
            return level switch
            {
                // Shares LoreStore.AllPerms rather than a separate literal so this can't silently
                // drift from the lore_admin ACL profile it's meant to match.
                GcpAccessLevel.Admin => LoreBackend.Database.LoreStore.AllPerms,
                GcpAccessLevel.Edit => new[] { "read", "write" },
                GcpAccessLevel.View => new[] { "read" },
                _ => Array.Empty<string>(),
            };
        }

        /// <summary>
        /// Unsubscribes from configuration-change notifications.
        /// </summary>
        public override void Dispose()
        {
            _changeSubscription?.Dispose();
            base.Dispose();
            GC.SuppressFinalize(this);
        }
    }
}
