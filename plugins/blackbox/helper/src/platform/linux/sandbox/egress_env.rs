//! The environment an agent confined to its internet-limit proxy starts with (N3): the variables
//! curl, git, pip, npm and most HTTP libraries read, and an ssh that goes through the proxy's
//! CONNECT (as macOS's launcher sets them). Local addresses are never proxied.

/// What a proxy on 127.0.0.1:*port* needs set; *git_ssh_set*: the person set `GIT_SSH_COMMAND`
/// themselves (theirs is kept).
pub fn variables(port: u16, git_ssh_set: bool) -> Vec<(&'static str, String)> {
    let url = format!("http://127.0.0.1:{port}");
    let local = "localhost,127.0.0.1,::1".to_string();
    let mut found: Vec<(&'static str, String)> = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        .into_iter().map(|name| (name, url.clone())).collect();
    found.push(("NO_PROXY", local.clone()));
    found.push(("no_proxy", local));
    if !git_ssh_set {
        // OpenBSD netcat speaks CONNECT (-X connect); the proxy then applies its rules to port 22.
        found.push(("GIT_SSH_COMMAND", format!("ssh -o \"ProxyCommand=nc -X connect -x 127.0.0.1:{port} %h %p\"")));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_confined_agent_is_pointed_at_its_own_proxy_and_never_for_local_addresses() {
        let set = variables(47800, false);
        for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY"] {
            assert!(set.contains(&(name, "http://127.0.0.1:47800".to_string())), "{name}");
        }
        assert!(set.contains(&("NO_PROXY", "localhost,127.0.0.1,::1".to_string())));
        assert!(set.iter().any(|(name, value)| *name == "GIT_SSH_COMMAND" && value.contains("-x 127.0.0.1:47800")));
        assert!(!variables(47800, true).iter().any(|(name, _)| *name == "GIT_SSH_COMMAND"), "the person's own is kept");
    }
}
