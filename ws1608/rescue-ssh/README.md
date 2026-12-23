# WS1608 独立救急反向 SSH 通道

此服务**完全独立于 HomeRelay 进程**。即使 HomeRelay 配置改错、升级失败或崩溃，仍可通过云端 `127.0.0.1:2222` SSH 登录玩客云进行排查和回滚。

## 1. 云服务器端准备（仅做一次）

```bash
sudo useradd --system --create-home --shell /usr/sbin/nologin tunnel-ssh
sudo -u tunnel-ssh mkdir -p /home/tunnel-ssh/.ssh
sudo chmod 700 /home/tunnel-ssh/.ssh
# 参考 cloud-authorized_keys.example 填入玩客云公钥，然后设置权限：
sudo chmod 600 /home/tunnel-ssh/.ssh/authorized_keys
sudo chown -R tunnel-ssh:tunnel-ssh /home/tunnel-ssh/.ssh
```

再在 `/etc/ssh/sshd_config` 末尾加专用账号策略（与 authorized_keys 限制双保险），然后 `sudo sshd -t && sudo systemctl reload ssh`：

```text
Match User tunnel-ssh
    AllowTcpForwarding remote
    AllowStreamLocalForwarding no
    GatewayPorts no
    PermitListen 127.0.0.1:2222
    MaxSessions 0
    PasswordAuthentication no
    KbdInteractiveAuthentication no
```

`MaxSessions 0` 禁 shell/登录/SFTP 会话，只保留转发；`AllowTcpForwarding remote` 禁本地转发。

## 2. 玩客云端准备

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ws1608-rescue
sudo mkdir -p /etc/ws1608
sudo ssh-keygen -t ed25519 -N '' -C ws1608-rescue -f /etc/ws1608/rescue_ed25519
# 采集云端主机指纹写入 known_hosts。注意 ssh-keyscan 本身不验证身份：
# 必须先在云服务器上执行 ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 拿到指纹，
# 与下面 keyscan 后 ssh-keygen -lf /etc/ws1608/known_hosts 的输出逐字核对一致才算数。
sudo ssh-keyscan -H 你的云服务器IP | sudo tee /etc/ws1608/known_hosts >/dev/null
sudo ssh-keygen -lf /etc/ws1608/known_hosts
sudo chown -R root:ws1608-rescue /etc/ws1608
sudo chmod 640 /etc/ws1608/rescue_ed25519
sudo chmod 644 /etc/ws1608/known_hosts /etc/ws1608/rescue_ed25519.pub
```

把 `/etc/ws1608/rescue_ed25519.pub` 的内容按 `cloud-authorized_keys.example` 格式放到云端，然后编辑 `ws1608-rescue-ssh.service` 中的 `SERVER_HOST`，再用 `ws1608/deploy.sh --with-rescue-ssh` 安装启用。

## 3. 救急登录方式

在云服务器上执行：

```bash
ssh -p 2222 玩客云用户名@127.0.0.1
```
