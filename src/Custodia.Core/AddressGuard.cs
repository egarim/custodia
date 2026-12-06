using System.Net;
using System.Net.Sockets;

namespace Custodia.Core;

/// <summary>
/// Resolves a host name to its addresses. Injected so the address guard resolves exactly once, through code
/// the host chooses, and so tests never perform a real DNS lookup.
/// </summary>
internal interface IHostResolver
{
    ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken);
}

/// <summary>
/// Thrown from the guard's connect callback when a destination is not a public address. It carries a fixed
/// message: no address, no host and nothing from the resolver, so a refusal leaks nothing into a result.
/// </summary>
internal sealed class AddressRefusedException : Exception
{
    public const string FixedMessage = "the destination is not a public address";

    public AddressRefusedException() : base(FixedMessage)
    {
    }
}

/// <summary>
/// C13: no secret to a private address. <see cref="CreateHandler"/> returns a <see cref="SocketsHttpHandler"/>
/// that never follows a redirect, never uses a proxy, and whose <see cref="SocketsHttpHandler.ConnectCallback"/>
/// resolves the request's host <b>once</b> through the injected <see cref="IHostResolver"/>, refuses the whole
/// connection if <i>any</i> returned address is not public, and connects only to the vetted address. The socket
/// layer never resolves the name again, so a DNS answer that changes between check and connect (rebinding)
/// cannot redirect the connection.
/// </summary>
internal static class AddressGuard
{
    /// <summary>
    /// The handler to give the HTTP executor. Redirects and proxies are off: a proxy would make the vetted
    /// address the proxy's, not the destination's, and a redirect is a second destination that was never vetted.
    /// </summary>
    public static SocketsHttpHandler CreateHandler(IHostResolver resolver) => CreateHandler(resolver, ConnectSocketAsync);

    /// <summary>
    /// As <see cref="CreateHandler(IHostResolver)"/>, with the final connect to the vetted endpoint injected,
    /// so a test can observe which endpoint the guard would open without opening one.
    /// </summary>
    internal static SocketsHttpHandler CreateHandler(
        IHostResolver resolver, Func<IPEndPoint, CancellationToken, ValueTask<Stream>> connect)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        ArgumentNullException.ThrowIfNull(connect);

        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            Proxy = null,
            UseCookies = false,
            ConnectCallback = (context, cancellationToken) =>
                ConnectGuardedAsync(context.DnsEndPoint, resolver, connect, cancellationToken),
        };
    }

    internal static async ValueTask<Stream> ConnectGuardedAsync(
        DnsEndPoint destination, IHostResolver resolver,
        Func<IPEndPoint, CancellationToken, ValueTask<Stream>> connect, CancellationToken cancellationToken)
    {
        var address = await ResolveVettedAsync(destination.Host, resolver, cancellationToken).ConfigureAwait(false);
        return await connect(new IPEndPoint(address, destination.Port), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Resolves <paramref name="host"/> once and returns the address to connect to, or throws
    /// <see cref="AddressRefusedException"/>. An IP literal is vetted as it is, without a lookup. An empty
    /// answer, or an answer with even one non-public address, is refused: a mixed answer is how a rebinding
    /// attacker gets a second chance, so no address in it is used.
    /// </summary>
    internal static async ValueTask<IPAddress> ResolveVettedAsync(
        string host, IHostResolver resolver, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(host)) throw new AddressRefusedException();

        IReadOnlyList<IPAddress> addresses;
        if (IPAddress.TryParse(host.Trim('[', ']'), out var literal))
            addresses = [literal];
        else
            addresses = await resolver.ResolveAsync(host, cancellationToken).ConfigureAwait(false) ?? [];

        if (addresses.Count == 0) throw new AddressRefusedException();
        foreach (var address in addresses)
        {
            if (address is null || !IsPublic(address)) throw new AddressRefusedException();
        }

        // Connect to a mapped IPv4 address as IPv4: that is the host it reaches, and it was vetted as such.
        var chosen = addresses[0];
        return chosen.IsIPv4MappedToIPv6 ? chosen.MapToIPv4() : chosen;
    }

    /// <summary>
    /// True only for a globally routable unicast address. IPv4: everything except this-network, private,
    /// CGNAT, loopback, link-local, IETF/benchmark/documentation ranges, 6to4 relay, multicast, reserved and
    /// broadcast. IPv6: only global unicast 2000::/3, minus the ranges that embed or tunnel an IPv4 address
    /// (Teredo, 6to4), IETF protocol assignments and documentation. An IPv4-mapped IPv6 address
    /// (<c>::ffff:a.b.c.d</c>) is judged as the IPv4 address it maps to.
    /// </summary>
    public static bool IsPublic(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();

        return address.AddressFamily switch
        {
            AddressFamily.InterNetwork => IsPublicV4(address.GetAddressBytes()),
            AddressFamily.InterNetworkV6 => IsPublicV6(address.GetAddressBytes()),
            _ => false,
        };
    }

    private static bool IsPublicV4(byte[] b)
    {
        if (b.Length != 4) return false;
        return !(
            b[0] == 0                                       // 0.0.0.0/8 this network, incl. unspecified
            || b[0] == 10                                   // 10/8 private
            || (b[0] == 100 && (b[1] & 0xC0) == 64)         // 100.64/10 CGNAT
            || b[0] == 127                                  // 127/8 loopback
            || (b[0] == 169 && b[1] == 254)                 // 169.254/16 link-local (cloud metadata)
            || (b[0] == 172 && (b[1] & 0xF0) == 16)         // 172.16/12 private
            || (b[0] == 192 && b[1] == 0 && b[2] == 0)      // 192.0.0/24 IETF protocol assignments
            || (b[0] == 192 && b[1] == 0 && b[2] == 2)      // 192.0.2/24 TEST-NET-1
            || (b[0] == 192 && b[1] == 88 && b[2] == 99)    // 192.88.99/24 6to4 relay
            || (b[0] == 192 && b[1] == 168)                 // 192.168/16 private
            || (b[0] == 198 && (b[1] & 0xFE) == 18)         // 198.18/15 benchmarking
            || (b[0] == 198 && b[1] == 51 && b[2] == 100)   // 198.51.100/24 TEST-NET-2
            || (b[0] == 203 && b[1] == 0 && b[2] == 113)    // 203.0.113/24 TEST-NET-3
            || b[0] >= 224);                                // 224/4 multicast, 240/4 reserved, broadcast
    }

    private static bool IsPublicV6(byte[] b)
    {
        if (b.Length != 16) return false;
        // Only 2000::/3 is global unicast. This excludes ::, ::1, IPv4-compatible ::a.b.c.d, 64:ff9b::/96
        // (NAT64), fc00::/7 (unique local), fe80::/10 (link-local), fec0::/10 (site-local) and ff00::/8.
        if ((b[0] & 0xE0) != 0x20) return false;
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return false; // 2001:db8::/32 documentation
        if (b[0] == 0x20 && b[1] == 0x01 && (b[2] & 0xFE) == 0x00) return false;          // 2001::/23 incl. Teredo 2001::/32
        if (b[0] == 0x20 && b[1] == 0x02) return false;                                   // 2002::/16 6to4 embeds IPv4
        return true;
    }

    private static async ValueTask<Stream> ConnectSocketAsync(IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
