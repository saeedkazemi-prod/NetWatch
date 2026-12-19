namespace NetWatch.Models;

/// <summary>Cached geo/WHOIS metadata for a single remote IP.</summary>
public sealed class IpInfo
{
    public string Ip { get; set; } = "";
    public string CountryCode { get; set; } = "";   // e.g. "US" (from ip-api)
    public string Country { get; set; } = "";        // e.g. "United States"
    public string Org { get; set; } = "";            // ISP / org (from ip-api)
    public string WhoisOrg { get; set; } = "";        // registrant company (from RDAP)
    public string WhoisCountry { get; set; } = "";
    public string WhoisNet { get; set; } = "";        // network / CIDR name
    public string Updated { get; set; } = "";
}
