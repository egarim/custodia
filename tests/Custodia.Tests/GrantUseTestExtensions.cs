using Custodia.Core;
using Custodia.Providers.Fake;

namespace Custodia.Tests;

/// <summary>
/// The earlier tests redeem with principal and audience only. The store no longer has that unchecked path:
/// every use names a provider and a port (A4). This helper sends the fake provider and HTTPS port that the
/// policy binds for the fake vault, so those tests go through the same checked <c>UseAsync</c>.
/// </summary>
internal static class GrantUseTestExtensions
{
    public static async Task<Grant?> RedeemAsync(
        this InMemoryGrantStore store, GrantId id, PrincipalId principal, string audience, CancellationToken cancellationToken)
    {
        var request = new GrantUseRequest(principal, audience, FakeCredentialProvider.ProviderName, DenyByDefaultPolicy.HttpsPort);
        var outcome = await store.UseAsync(id, request, cancellationToken).ConfigureAwait(false);
        Assert.Equal(outcome.Result == GrantUseResult.Released, outcome.Grant is not null);
        return outcome.Grant;
    }
}
