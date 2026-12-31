export namespace main {
	
	export class CountryNode {
	    slug: string;
	    name: string;
	    country_code: string;
	    protocol: string;
	    is_default: boolean;
	    doh_url: string;
	
	    static createFrom(source: any = {}) {
	        return new CountryNode(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.slug = source["slug"];
	        this.name = source["name"];
	        this.country_code = source["country_code"];
	        this.protocol = source["protocol"];
	        this.is_default = source["is_default"];
	        this.doh_url = source["doh_url"];
	    }
	}
	export class AccountInfo {
	    logged_in: boolean;
	    server_url: string;
	    username: string;
	    label: string;
	    active: boolean;
	    plan_mode: string;
	    quota_bytes: number;
	    used_bytes: number;
	    remaining_bytes: number;
	    used_percent: number;
	    expires_at: string;
	    doh_url: string;
	    relay_addr: string;
	    selected_node_slug: string;
	    nodes: CountryNode[];
	    last_updated: string;
	
	    static createFrom(source: any = {}) {
	        return new AccountInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.logged_in = source["logged_in"];
	        this.server_url = source["server_url"];
	        this.username = source["username"];
	        this.label = source["label"];
	        this.active = source["active"];
	        this.plan_mode = source["plan_mode"];
	        this.quota_bytes = source["quota_bytes"];
	        this.used_bytes = source["used_bytes"];
	        this.remaining_bytes = source["remaining_bytes"];
	        this.used_percent = source["used_percent"];
	        this.expires_at = source["expires_at"];
	        this.doh_url = source["doh_url"];
	        this.relay_addr = source["relay_addr"];
	        this.selected_node_slug = source["selected_node_slug"];
	        this.nodes = this.convertValues(source["nodes"], CountryNode);
	        this.last_updated = source["last_updated"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ConnectionStatus {
	    connected: boolean;
	    doh_url: string;
	    local_dns_addr: string;
	    system_dns_active: boolean;
	    system_dns_services?: string[];
	    firewall_enabled: boolean;
	    firewall_active: boolean;
	    firewall_sinkhole: boolean;
	    queries_total: number;
	    queries_failed: number;
	    bytes_sent: number;
	    bytes_received: number;
	    last_latency_ms: number;
	    connected_since: string;
	    uptime_seconds: number;
	
	    static createFrom(source: any = {}) {
	        return new ConnectionStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.connected = source["connected"];
	        this.doh_url = source["doh_url"];
	        this.local_dns_addr = source["local_dns_addr"];
	        this.system_dns_active = source["system_dns_active"];
	        this.system_dns_services = source["system_dns_services"];
	        this.firewall_enabled = source["firewall_enabled"];
	        this.firewall_active = source["firewall_active"];
	        this.firewall_sinkhole = source["firewall_sinkhole"];
	        this.queries_total = source["queries_total"];
	        this.queries_failed = source["queries_failed"];
	        this.bytes_sent = source["bytes_sent"];
	        this.bytes_received = source["bytes_received"];
	        this.last_latency_ms = source["last_latency_ms"];
	        this.connected_since = source["connected_since"];
	        this.uptime_seconds = source["uptime_seconds"];
	    }
	}
	export class DoHProfile {
	    id: string;
	    name: string;
	    doh_url: string;
	    local_dns_addr: string;
	    system_dns: boolean;
	
	    static createFrom(source: any = {}) {
	        return new DoHProfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.doh_url = source["doh_url"];
	        this.local_dns_addr = source["local_dns_addr"];
	        this.system_dns = source["system_dns"];
	    }
	}
	export class AppState {
	    app_version: string;
	    server_url: string;
	    has_token: boolean;
	    masked_token: string;
	    doh_url: string;
	    relay_addr: string;
	    local_dns_addr: string;
	    system_dns: boolean;
	    firewall_enabled: boolean;
	    profiles: DoHProfile[];
	    active_profile_id: string;
	    connection: ConnectionStatus;
	    account: AccountInfo;
	
	    static createFrom(source: any = {}) {
	        return new AppState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.app_version = source["app_version"];
	        this.server_url = source["server_url"];
	        this.has_token = source["has_token"];
	        this.masked_token = source["masked_token"];
	        this.doh_url = source["doh_url"];
	        this.relay_addr = source["relay_addr"];
	        this.local_dns_addr = source["local_dns_addr"];
	        this.system_dns = source["system_dns"];
	        this.firewall_enabled = source["firewall_enabled"];
	        this.profiles = this.convertValues(source["profiles"], DoHProfile);
	        this.active_profile_id = source["active_profile_id"];
	        this.connection = this.convertValues(source["connection"], ConnectionStatus);
	        this.account = this.convertValues(source["account"], AccountInfo);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	
	export class DomainStat {
	    domain: string;
	    queries: number;
	    bytes_total: number;
	    bytes_in: number;
	    bytes_out: number;
	    last_ip: string;
	    last_latency_ms: number;
	
	    static createFrom(source: any = {}) {
	        return new DomainStat(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.domain = source["domain"];
	        this.queries = source["queries"];
	        this.bytes_total = source["bytes_total"];
	        this.bytes_in = source["bytes_in"];
	        this.bytes_out = source["bytes_out"];
	        this.last_ip = source["last_ip"];
	        this.last_latency_ms = source["last_latency_ms"];
	    }
	}
	export class ProfileListState {
	    profiles: DoHProfile[];
	    active_profile_id: string;
	
	    static createFrom(source: any = {}) {
	        return new ProfileListState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.profiles = this.convertValues(source["profiles"], DoHProfile);
	        this.active_profile_id = source["active_profile_id"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class QueryLogEntry {
	    id: number;
	    timestamp: string;
	    domain: string;
	    qtype: string;
	    protocol: string;
	    rcode: string;
	    answers: string[];
	    bytes_in: number;
	    bytes_out: number;
	    latency_ms: number;
	    status: string;
	
	    static createFrom(source: any = {}) {
	        return new QueryLogEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.timestamp = source["timestamp"];
	        this.domain = source["domain"];
	        this.qtype = source["qtype"];
	        this.protocol = source["protocol"];
	        this.rcode = source["rcode"];
	        this.answers = source["answers"];
	        this.bytes_in = source["bytes_in"];
	        this.bytes_out = source["bytes_out"];
	        this.latency_ms = source["latency_ms"];
	        this.status = source["status"];
	    }
	}
	export class QueryResult {
	    domain: string;
	    addresses: string[];
	    latency_ms: number;
	    rcode: number;
	    rcode_text: string;
	
	    static createFrom(source: any = {}) {
	        return new QueryResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.domain = source["domain"];
	        this.addresses = source["addresses"];
	        this.latency_ms = source["latency_ms"];
	        this.rcode = source["rcode"];
	        this.rcode_text = source["rcode_text"];
	    }
	}
	export class UpdateInfo {
	    current_version: string;
	    latest_version: string;
	    update_available: boolean;
	    release_url: string;
	    download_url: string;
	    published_at: string;
	    notes: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new UpdateInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.current_version = source["current_version"];
	        this.latest_version = source["latest_version"];
	        this.update_available = source["update_available"];
	        this.release_url = source["release_url"];
	        this.download_url = source["download_url"];
	        this.published_at = source["published_at"];
	        this.notes = source["notes"];
	        this.error = source["error"];
	    }
	}

}

