package provider

// Category values used by the catalog.
const (
	catMailbox   = "mailbox"
	catGateway   = "gateway"
	catESP       = "esp"
	catForward   = "forwarding"
	catDMARC     = "dmarc-reporting"
	catDNSHost   = "dns-hosting"
	maxEvidence  = 8
	maxNameBytes = 253
)

// categories is the closed set of catalog categories.
var categories = map[string]bool{
	catMailbox: true, catGateway: true, catESP: true,
	catForward: true, catDMARC: true, catDNSHost: true,
}

// entry is one provider and the published names that identify it.
//
// Host patterns (MX, SPF, Report, NS) match on DNS label boundaries: the
// pattern "google.com" matches "google.com" and "a.google.com" and nothing
// else. A pattern label may end in "#", which stands for one or more digits
// ("awsdns-#" matches "awsdns-42"). Only list names that the provider
// controls and that do not host unrelated customers' names.
type entry struct {
	ID       string
	Name     string
	Category string

	MX     []string // inbound exchange host suffixes
	SPF    []string // include and redirect domain suffixes
	Report []string // DMARC rua/ruf and TLS-RPT destination domain suffixes
	NS     []string // authoritative name server host suffixes

	DKIM       []string // exact selector names
	DKIMPrefix []string // selector name prefixes
}

// catalog lists the known providers. Order is irrelevant: results are sorted.
var catalog = []entry{
	// Mailbox providers.
	{ID: "google-workspace", Name: "Google Workspace", Category: catMailbox,
		MX:  []string{"aspmx.l.google.com", "googlemail.com", "smtp.google.com"},
		SPF: []string{"_spf.google.com"}, DKIM: []string{"google"}},
	{ID: "microsoft-365", Name: "Microsoft 365", Category: catMailbox,
		MX:  []string{"mail.protection.outlook.com", "mx.microsoft", "mail.protection.office365.us", "mail.protection.partner.outlook.cn"},
		SPF: []string{"spf.protection.outlook.com", "spf.protection.office365.us", "spf.protection.partner.outlook.cn"}},
	{ID: "zoho-mail", Name: "Zoho Mail", Category: catMailbox,
		MX:  []string{"zoho.com", "zoho.eu", "zoho.in", "zoho.com.au", "zoho.jp"},
		SPF: []string{"zoho.com", "zoho.eu", "zoho.in", "zoho.com.au", "zoho.jp"}},
	{ID: "fastmail", Name: "Fastmail", Category: catMailbox,
		MX: []string{"messagingengine.com"}, SPF: []string{"spf.messagingengine.com"},
		DKIM: []string{"fm1", "fm2", "fm3"}},
	{ID: "proton-mail", Name: "Proton Mail", Category: catMailbox,
		MX: []string{"protonmail.ch"}, SPF: []string{"_spf.protonmail.ch"},
		DKIM: []string{"protonmail", "protonmail2", "protonmail3"}},
	{ID: "apple-icloud-mail", Name: "iCloud Mail", Category: catMailbox,
		MX: []string{"mail.icloud.com"}, SPF: []string{"icloud.com"}},
	// yahoodns.net carries the MX of the whole Yahoo mail platform, AOL included.
	{ID: "yahoo-mail", Name: "Yahoo Mail platform (Yahoo, AOL)", Category: catMailbox,
		MX: []string{"yahoodns.net"}},
	{ID: "yandex-mail", Name: "Yandex Mail", Category: catMailbox,
		MX: []string{"mx.yandex.net"}, SPF: []string{"_spf.yandex.net"}},
	// include:secureserver.net is GoDaddy's general sending include (hosting
	// and relays as well as mailboxes), so SPF alone does not show a GoDaddy
	// mailbox. It is listed with the sending services below.
	{ID: "godaddy-email", Name: "GoDaddy Email", Category: catMailbox,
		MX: []string{"secureserver.net"}},
	{ID: "rackspace-email", Name: "Rackspace Email", Category: catMailbox,
		MX: []string{"emailsrvr.com"}, SPF: []string{"emailsrvr.com"}},
	{ID: "titan-email", Name: "Titan Email", Category: catMailbox,
		MX: []string{"titan.email"}, SPF: []string{"spf.titan.email"}},
	{ID: "namecheap-private-email", Name: "Namecheap Private Email", Category: catMailbox,
		MX: []string{"privateemail.com"}, SPF: []string{"spf.privateemail.com"}},
	{ID: "migadu", Name: "Migadu", Category: catMailbox,
		MX: []string{"migadu.com"}, SPF: []string{"spf.migadu.com"}},
	{ID: "mailbox-org", Name: "mailbox.org", Category: catMailbox,
		MX: []string{"mailbox.org"}, SPF: []string{"mailbox.org"}},
	{ID: "ovh-email", Name: "OVHcloud Email", Category: catMailbox,
		MX: []string{"mail.ovh.net"}, SPF: []string{"mx.ovh.com"}},
	{ID: "gandi-mail", Name: "Gandi Mail", Category: catMailbox,
		MX: []string{"mail.gandi.net"}, SPF: []string{"_mailcust.gandi.net"}},
	{ID: "infomaniak-mail", Name: "Infomaniak Mail", Category: catMailbox,
		MX: []string{"infomaniak.ch"}, SPF: []string{"infomaniak.ch"}},
	{ID: "tencent-exmail", Name: "Tencent Exmail", Category: catMailbox,
		MX: []string{"mxbiz1.qq.com", "mxbiz2.qq.com"}, SPF: []string{"spf.mail.qq.com"}},

	// Inbound forwarding services.
	{ID: "cloudflare-email-routing", Name: "Cloudflare Email Routing", Category: catForward,
		MX: []string{"mx.cloudflare.net"}, SPF: []string{"_spf.mx.cloudflare.net"}},
	{ID: "improvmx", Name: "ImprovMX", Category: catForward,
		MX: []string{"improvmx.com"}, SPF: []string{"spf.improvmx.com"}},

	// Secure email gateways.
	{ID: "proofpoint", Name: "Proofpoint", Category: catGateway,
		MX: []string{"pphosted.com", "ppe-hosted.com"}, SPF: []string{"pphosted.com"}},
	{ID: "mimecast", Name: "Mimecast", Category: catGateway,
		MX: []string{"mimecast.com", "mimecast-offshore.com"}, SPF: []string{"mimecast.com", "mimecast-offshore.com"}},
	{ID: "barracuda-email-security", Name: "Barracuda Email Security", Category: catGateway,
		MX: []string{"barracudanetworks.com"}, SPF: []string{"barracudanetworks.com"}},
	{ID: "cisco-secure-email", Name: "Cisco Secure Email", Category: catGateway,
		MX: []string{"iphmx.com"}},
	{ID: "trend-micro-email-security", Name: "Trend Micro Email Security", Category: catGateway,
		MX: []string{"tmes.trendmicro.com", "tmes.trendmicro.eu"}},
	{ID: "symantec-email-security-cloud", Name: "Symantec Email Security.cloud", Category: catGateway,
		MX: []string{"messagelabs.com"}, SPF: []string{"messagelabs.com"}},
	{ID: "forcepoint-email-security", Name: "Forcepoint Email Security", Category: catGateway,
		MX: []string{"mailcontrol.com"}},
	{ID: "cloudflare-area-1", Name: "Cloudflare Email Security (Area 1)", Category: catGateway,
		MX: []string{"cf-emailsecurity.net", "mxrecord.io", "mxrecord.mx"}},
	{ID: "hornetsecurity", Name: "Hornetsecurity", Category: catGateway,
		MX: []string{"hornetsecurity.com"}, SPF: []string{"hornetsecurity.com"}},
	{ID: "spamexperts", Name: "SpamExperts (N-able Mail Assure)", Category: catGateway,
		MX: []string{"antispamcloud.com"}, SPF: []string{"antispamcloud.com"}},

	// Email sending platforms and services that send on a domain's behalf.
	{ID: "godaddy-outbound", Name: "GoDaddy outbound mail", Category: catESP,
		SPF: []string{"secureserver.net"}},
	{ID: "amazon-ses", Name: "Amazon SES", Category: catESP,
		SPF: []string{"amazonses.com"}},
	{ID: "sendgrid", Name: "Twilio SendGrid", Category: catESP,
		SPF: []string{"sendgrid.net"}},
	{ID: "mailgun", Name: "Mailgun", Category: catESP,
		MX: []string{"mailgun.org"}, SPF: []string{"mailgun.org"}},
	{ID: "mailchimp", Name: "Mailchimp", Category: catESP,
		SPF: []string{"servers.mcsv.net"}},
	{ID: "mandrill", Name: "Mandrill", Category: catESP,
		SPF: []string{"spf.mandrillapp.com"}, DKIM: []string{"mandrill"}},
	{ID: "postmark", Name: "Postmark", Category: catESP,
		MX: []string{"inbound.postmarkapp.com"}, SPF: []string{"spf.mtasv.net"}},
	{ID: "sparkpost", Name: "SparkPost", Category: catESP,
		SPF: []string{"sparkpostmail.com"}, DKIMPrefix: []string{"scph"}},
	{ID: "brevo", Name: "Brevo", Category: catESP,
		SPF: []string{"spf.brevo.com", "spf.sendinblue.com"}, DKIM: []string{"brevo1", "brevo2"}},
	{ID: "mailjet", Name: "Mailjet", Category: catESP,
		SPF: []string{"spf.mailjet.com"}, DKIM: []string{"mailjet"}},
	{ID: "elastic-email", Name: "Elastic Email", Category: catESP,
		SPF: []string{"_spf.elasticemail.com"}},
	{ID: "smtp2go", Name: "SMTP2GO", Category: catESP,
		SPF: []string{"spf.smtp2go.com"}},
	{ID: "mailchannels", Name: "MailChannels", Category: catESP,
		SPF: []string{"relay.mailchannels.net"}},
	{ID: "mailerlite", Name: "MailerLite", Category: catESP,
		SPF: []string{"_spf.mlsend.com"}},
	{ID: "constant-contact", Name: "Constant Contact", Category: catESP,
		SPF: []string{"spf.constantcontact.com"}, DKIM: []string{"ctct1", "ctct2"}},
	{ID: "campaign-monitor", Name: "Campaign Monitor", Category: catESP,
		SPF: []string{"_spf.createsend.com"}},
	{ID: "hubspot", Name: "HubSpot", Category: catESP,
		SPF: []string{"hubspotemail.net"}, DKIM: []string{"hs1", "hs2"}, DKIMPrefix: []string{"hs1-", "hs2-"}},
	{ID: "salesforce", Name: "Salesforce", Category: catESP,
		SPF: []string{"_spf.salesforce.com"}},
	{ID: "salesforce-marketing-cloud", Name: "Salesforce Marketing Cloud", Category: catESP,
		SPF: []string{"exacttarget.com"}},
	{ID: "marketo", Name: "Adobe Marketo Engage", Category: catESP,
		SPF: []string{"mktomail.com"}},
	{ID: "zendesk", Name: "Zendesk", Category: catESP,
		SPF: []string{"mail.zendesk.com"}, DKIM: []string{"zendesk1", "zendesk2"}},
	{ID: "freshdesk", Name: "Freshdesk", Category: catESP,
		SPF: []string{"email.freshdesk.com"}},
	{ID: "intercom", Name: "Intercom", Category: catESP,
		SPF: []string{"_spf.intercom.io"}},
	{ID: "atlassian", Name: "Atlassian", Category: catESP,
		SPF: []string{"_spf.atlassian.net"}},
	{ID: "shopify", Name: "Shopify", Category: catESP,
		SPF: []string{"shops.shopify.com"}},
	{ID: "zoho-campaigns", Name: "Zoho Campaigns", Category: catESP,
		SPF: []string{"zcsend.net"}},

	// DMARC and TLS-RPT report processors.
	{ID: "dmarcian", Name: "dmarcian", Category: catDMARC,
		Report: []string{"dmarcian.com", "dmarcian-eu.com"}},
	{ID: "valimail", Name: "Valimail", Category: catDMARC,
		Report: []string{"vali.email", "valimail.com"}},
	{ID: "proofpoint-efd", Name: "Proofpoint Email Fraud Defense", Category: catDMARC,
		Report: []string{"emaildefense.proofpoint.com"}},
	{ID: "agari", Name: "Agari", Category: catDMARC,
		Report: []string{"agari.com"}},
	{ID: "red-sift-ondmarc", Name: "Red Sift OnDMARC", Category: catDMARC,
		Report: []string{"ondmarc.com", "redsift.cloud"}},
	{ID: "postmark-dmarc", Name: "Postmark DMARC Digests", Category: catDMARC,
		Report: []string{"dmarc.postmarkapp.com"}},
	{ID: "cloudflare-dmarc", Name: "Cloudflare DMARC Management", Category: catDMARC,
		Report: []string{"dmarc-reports.cloudflare.net", "dmarc.cloudflare.com"}},
	{ID: "easydmarc", Name: "EasyDMARC", Category: catDMARC,
		Report: []string{"easydmarc.com", "easydmarc.eu", "easydmarc.us"}},
	{ID: "uriports", Name: "URIports", Category: catDMARC,
		Report: []string{"uriports.com"}},
	{ID: "dmarcly", Name: "DMARCLY", Category: catDMARC,
		Report: []string{"dmarcly.com"}},
	{ID: "sendmarc", Name: "Sendmarc", Category: catDMARC,
		Report: []string{"sendmarc.com"}},
	{ID: "powerdmarc", Name: "PowerDMARC", Category: catDMARC,
		Report: []string{"powerdmarc.com"}},
	{ID: "mailhardener", Name: "Mailhardener", Category: catDMARC,
		Report: []string{"mailhardener.com"}},
	{ID: "skydmarc", Name: "SkyDMARC", Category: catDMARC,
		Report: []string{"skydmarc.com"}},

	// DNS hosting.
	{ID: "cloudflare-dns", Name: "Cloudflare DNS", Category: catDNSHost,
		NS: []string{"ns.cloudflare.com"}},
	{ID: "aws-route-53", Name: "Amazon Route 53", Category: catDNSHost,
		NS: []string{"awsdns-#.com", "awsdns-#.net", "awsdns-#.org", "awsdns-#.co.uk"}},
	{ID: "azure-dns", Name: "Azure DNS", Category: catDNSHost,
		NS: []string{"azure-dns.com", "azure-dns.net", "azure-dns.org", "azure-dns.info"}},
	// These name servers also served zones registered through Google Domains.
	{ID: "google-cloud-dns", Name: "Google Cloud DNS", Category: catDNSHost,
		NS: []string{"googledomains.com"}},
	{ID: "ns1", Name: "NS1", Category: catDNSHost,
		NS: []string{"nsone.net"}},
	{ID: "ultradns", Name: "UltraDNS", Category: catDNSHost,
		NS: []string{"ultradns.net", "ultradns.com", "ultradns.org", "ultradns.biz"}},
	{ID: "oracle-dyn", Name: "Oracle Dyn", Category: catDNSHost,
		NS: []string{"dynect.net"}},
	{ID: "akamai-edge-dns", Name: "Akamai Edge DNS", Category: catDNSHost,
		NS: []string{"akam.net"}},
	{ID: "godaddy-dns", Name: "GoDaddy DNS", Category: catDNSHost,
		NS: []string{"domaincontrol.com"}},
	{ID: "namecheap-dns", Name: "Namecheap DNS", Category: catDNSHost,
		NS: []string{"registrar-servers.com"}},
	{ID: "digitalocean-dns", Name: "DigitalOcean DNS", Category: catDNSHost,
		NS: []string{"digitalocean.com"}},
	{ID: "linode-dns", Name: "Linode DNS", Category: catDNSHost,
		NS: []string{"ns#.linode.com"}},
	{ID: "vercel-dns", Name: "Vercel DNS", Category: catDNSHost,
		NS: []string{"vercel-dns.com"}},
	{ID: "hurricane-electric-dns", Name: "Hurricane Electric DNS", Category: catDNSHost,
		NS: []string{"ns#.he.net"}},
	{ID: "dnsimple", Name: "DNSimple", Category: catDNSHost,
		NS: []string{"dnsimple.com"}},
	{ID: "gandi-dns", Name: "Gandi DNS", Category: catDNSHost,
		NS: []string{"gandi.net"}},
	{ID: "ovh-dns", Name: "OVHcloud DNS", Category: catDNSHost,
		NS: []string{"dns#.ovh.net", "ns#.ovh.net"}},
	{ID: "ionos-dns", Name: "IONOS DNS", Category: catDNSHost,
		NS: []string{"ui-dns.com", "ui-dns.de", "ui-dns.org", "ui-dns.biz"}},
	{ID: "hetzner-dns", Name: "Hetzner DNS", Category: catDNSHost,
		NS: []string{"ns.hetzner.com", "ns.hetzner.de", "first-ns.de", "second-ns.com", "second-ns.de"}},
	{ID: "wix-dns", Name: "Wix DNS", Category: catDNSHost,
		NS: []string{"wixdns.net"}},
	{ID: "bunny-dns", Name: "bunny.net DNS", Category: catDNSHost,
		NS: []string{"bunny.net"}},
	{ID: "porkbun-dns", Name: "Porkbun DNS", Category: catDNSHost,
		NS: []string{"porkbun.com"}},
	{ID: "cloudns", Name: "ClouDNS", Category: catDNSHost,
		NS: []string{"cloudns.net"}},
	{ID: "dns-made-easy", Name: "DNS Made Easy", Category: catDNSHost,
		NS: []string{"dnsmadeeasy.com"}},
	{ID: "alibaba-cloud-dns", Name: "Alibaba Cloud DNS", Category: catDNSHost,
		NS: []string{"alidns.com", "hichina.com"}},
	{ID: "dnspod", Name: "DNSPod", Category: catDNSHost,
		NS: []string{"dnspod.net"}},
}
