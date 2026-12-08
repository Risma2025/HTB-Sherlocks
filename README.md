# HTB Sherlock Phantom Writeup

- **Platform:** Hack The Box – Sherlocks
- **Prepared by:** `Risma Fareedh`
- **Sherlock Author:** `mtzsec`
- **Difficulty:** `Easy`

<img width="1312" height="592" alt="solved-phantom" src="https://github.com/user-attachments/assets/ab49a83c-17f8-4d58-8725-7e02972c9e24" />

---

## Description

Phantom is a memory forensics investigation of a compromised Linux server. The only evidence is a raw memory image (`dump_srv.mem`) captured before the host was isolated, along with the Volatility 3 symbol file for the server's kernel (`Ubuntu_6.8.0-87-generic`). Because the rootkit hides from standard tools such as `lsmod`, `netstat` and `ls`, the investigation has to be done from memory rather than from the live system. The investigation follows the rootkit through its full lifecycle:

- **Detection:** Finding the kernel module that unlinked itself from the module list, and identifying the taint flags (`OOT_MODULE`, `UNSIGNED_MODULE`) raised when the unsigned, out-of-tree module was loaded.
- **Loading:** Using the kernel ring buffer to establish when the module was loaded and which process loaded it.
- **Hooking:** Mapping how the rootkit intercepts the kernel, including a hooked tracepoint, the ftrace hooks, the functions that hide files and IPv4 connections, an ICMP-based covert channel, and the single callback that handles every hook.
- **Command and control:** Identifying the reverse shells and the remote IP address and port they connect to by correlating process sockets with bash processes.
- **Privilege escalation:** Spotting an anomalous environment variable that points to how the attacker gained elevated access.

By the end of the Sherlock, players will have used Volatility 3 to detect hidden kernel modules, analyze ftrace and tracepoint hooks, and recover network and process artifacts to build a complete picture of the compromise.

## Scenario

> `A Linux server in your organization has been exhibiting suspicious behavior. Network monitoring detected unusual outbound connections to an unknown IP address, and system administrators noticed that several standard diagnostic commands were returning incomplete information. A memory dump was captured from the compromised server before isolation. Your task is to analyze this memory dump to uncover evidence of a sophisticated rootkit infection, map its capabilities, and document all indicators of compromise.`

## Artifacts Provided

  - `dump_srv.mem` - Linux memory image of the compromised server
  - `Ubuntu_6.8.0-87-generic.json` - Volatility 3 ISF symbol file matching the image's kernel

## Skills Learnt

- Linux memory forensics
- Volatility 3 (Linux plugins)
- Linux rootkit (LKM) detection
- Ftrace and tracepoint hook analysis
- Identifying C2 channels from process sockets

---

## Initial Analysis

To begin the analysis, the password-protected ZIP file was unlocked using the password `hacktheblue`.

```bash
unzip -P hacktheblue ~/Downloads/Phantom.zip -d ~/Downloads/phantom
```

<img width="894" height="113" alt="1 sherlock-phantom" src="https://github.com/user-attachments/assets/83258d4e-6f3d-4f10-bfac-4837f62b4063" />

The archive contains a raw memory image (`dump_srv.mem`) and a Volatility 3 symbol file (`Ubuntu_6.8.0-87-generic.json`). Linux memory analysis in Volatility 3 needs a symbol table (ISF) that matches the exact kernel build of the image, so the symbol file has to be installed before any plugin will work.

Volatility 3 was installed with `pip`, and the ISF file was copied into a `symbols/linux` directory that Volatility's symbol resolver searches.

```bash
pip install volatility3 --break-system-packages
mkdir -p ~/Downloads/symbols/linux
cp ~/Downloads/phantom/phantom/Ubuntu_6.8.0-87-generic.json ~/Downloads/symbols/linux/
```

<img width="1200" height="243" alt="2 sherlock-phantom" src="https://github.com/user-attachments/assets/44c9e4c6-ef0a-4a82-87d7-e68e03b4583b" />

---

## Questions

### 1. What is the name of the hidden kernel module?

A kernel rootkit usually unlinks itself from the kernel's module list so that `lsmod` and `/proc/modules` do not show it. Volatility's `linux.malware.hidden_modules` plugin works around this by scanning kernel memory for module structures that are *not* in the linked list.

```bash
vol -f ~/Downloads/phantom/phantom/dump_srv.mem -s ~/Downloads/symbols linux.malware.hidden_modules.Hidden_modules
```
<img width="1200" height="132" alt="3 sherlock-phantom-task-1-2" src="https://github.com/user-attachments/assets/3e57034a-b89f-43da-816a-a8536f75ff87" />

The plugin reports a single module that is not in the normal list, named `singularity`, with a code size of `0x19000`.

---

### 2. What kernel taint flags are set for the rootkit module?(comma-separated, alphabetical order)

The same output answers this question. The `Taints` column shows which kernel taint flags the module triggered when it was loaded.

- `OOT_MODULE` - the module was built out-of-tree (not part of the kernel source).
- `UNSIGNED_MODULE` - the module has no valid signature.

Both are strong indicators of a module that was compiled and loaded by someone other than the OS vendor.

---

### 3. At what exact time (in seconds since boot) was the rootkit module loaded?

The kernel ring buffer (`dmesg`) is preserved in memory. When an unsigned out-of-tree module is loaded, the kernel logs a taint message that includes the loading task's PID and a timestamp in seconds since boot.

```bash
vol -f ~/Downloads/phantom/phantom/dump_srv.mem -s ~/Downloads/symbols linux.kmsg.Kmsg > kmsg.out
grep -i "singularity" kmsg.out
```
<img width="1172" height="84" alt="4 sherlock-phanom-task-3-4" src="https://github.com/user-attachments/assets/dd57ea64-ee56-47f8-8475-54a8be87eff6" />

### 4. What was the PID of the process that loaded the rootkit module?

Two messages mention `singularity`:

- `warn`: *loading out-of-tree module taints kernel*
- `notice`: *module verification failed: signature and/or required key missing - tainting kernel*

Both are logged by `Task(2669)`. The warning appears at `2490.473832` and the verification failure follows at `2490.473840`. The module was therefore loaded about 2,490 seconds after boot by PID 2669.

---

### 5. Which kernel tracepoint is hooked by the rootkit?

Besides ftrace, a rootkit can attach its own probe to a kernel tracepoint to get a callback whenever a kernel event happens. `linux.tracing.tracepoints.CheckTracepoints` lists tracepoints that have probes attached and the module that owns each probe.

```bash
vol -f ~/Downloads/phantom/phantom/dump_srv.mem -s ~/Downloads/symbols linux.tracing.tracepoints.CheckTracepoints
```
<img width="1200" height="111" alt="5 sherlock-phantom-task-5" src="https://github.com/user-attachments/assets/c867b6f1-48f1-49f9-9161-e79076b136fc" />

Only one row is returned, and its `Module` column is `singularity`. The probe address (`0xffffc0b3a990`) lies inside the rootkit's memory range, and the module address (`0xffffc0b42640`) matches the offset of the hidden module found in Task 1. The tracepoint is `sched_process_fork`, so the rootkit gets a callback every time a new process is forked.

---

### 6. What is the IP address of the command and control server?
### 7. What port is the C2 server listening on?
### 8. What are the PIDs of the compromised bash processes connected to the C2 server? (comma-separated, ascending order)

To find the command-and-control channel, we list every socket per process with `linux.sockstat` and filter for `bash` processes with `ESTABLISHED` connections. A shell holding an outbound TCP connection is a classic sign of a reverse shell.

```bash
vol -f ~/Downloads/phantom/phantom/dump_srv.mem -s ~/Downloads/symbols linux.sockstat.Sockstat > sockstat.out
grep -i "bash" sockstat.out | grep "ESTABLISHED"
```
<img width="1300" height="192" alt="6 sherlock-phantom-task-6-7-8" src="https://github.com/user-attachments/assets/89d1a0ac-1d70-4e48-a450-5f8ac38b6417" />

Three different bash processes are connected to the same remote endpoint, each from a different local port:

| PID | Local Address | Remote Address |
|---|---|---|
| 2693 | 192.168.200.177:48440 | 192.168.200.164:8081 |
| 2695 | 192.168.200.177:48444 | 192.168.200.164:8081 |
| 2698 | 192.168.200.177:48454 | 192.168.200.164:8081 |

The victim is `192.168.200.177` and the attacker's C2 is `192.168.200.164` on port `8081`. Each PID appears three times because the socket is attached to three file descriptors (0, 1 and 2), meaning stdin, stdout and stderr are all redirected to the socket. This is the standard signature of a bash reverse shell.

---

### 9. How many hooks has the rootkit installed?

Singularity does not patch the syscall table directly. It uses **ftrace**, the kernel's function-tracing facility, to redirect kernel functions to its own code. Because of this, `linux.malware.check_syscall` comes back clean, and the hooks only show up in the ftrace data. `linux.tracing.ftrace.CheckFtrace` lists every ftrace-hooked function, the callback handling it, and the module that owns the callback.

```bash
vol -f ~/Downloads/phantom/phantom/dump_srv.mem -s ~/Downloads/symbols linux.tracing.ftrace.CheckFtrace > ftrace.out
grep "singularity" ftrace.out
```
<img width="1200" height="492" alt="7 sherlock-phantom" src="https://github.com/user-attachments/assets/c1fe1bb1-93d4-4e54-b8a8-9be48087e5a2" />

The output shows many hooked syscalls, each in both the 32-bit (`__ia32_*`) and 64-bit (`__x64_*`) form, for example `bpf`, `readlink`, `chdir`, `io_uring_enter`, `tee`, `splice`, `vmsplice`, `copy_file_range`, `sendfile` and `pwritev`.

```bash
grep -c "singularity" ftrace.out
```
<img width="638" height="61" alt="sherlock-phantom-tasks-9" src="https://github.com/user-attachments/assets/76f557b4-58d9-4d89-8d3f-df69397c6bbc" />

Hook count.** `grep -c` returns `82` lines owned by `singularity`.

### 10. Which function is hooked to hide IPv4 network connections?

```bash
grep -i "tcp4_seq_show" ftrace.out      
```
<img width="1100" height="87" alt="sherlock-phantom-tasks-10" src="https://github.com/user-attachments/assets/ed47757f-1b17-46d1-a471-60ed353429a6" />

 IPv4 hiding.** The hooked function is `tcp4_seq_show`, which generates the IPv4 connection list read by tools such as `netstat` and `ss` (via `/proc/net/tcp`). Filtering entries out of this function hides the attacker's connections from the admin.
 
### 11. How many variants of getdents syscalls are hooked?

```bash
grep -i "getdents" ftrace.out            
```
<img width="1100" height="137" alt="sherlock-phantom-tasks-11" src="https://github.com/user-attachments/assets/99eedf65-ca2d-46c3-9ac1-1b5c82f0294b" />

getdents variants.** Five variants are hooked. Hooking all of them lets the rootkit hide files and directories regardless of which variant a program uses:

- `__ia32_compat_sys_getdents`
- `__ia32_sys_getdents`
- `__ia32_sys_getdents64`
- `__x64_sys_getdents`
- `__x64_sys_getdents64`
  
### 12. Which function is hooked to enable an ICMP-based covert channel?

```bash
grep -i "icmp" ftrace.out
```
<img width="1100" height="81" alt="sherlock-phantom-tasks-12" src="https://github.com/user-attachments/assets/4893289f-d02d-49d7-bca6-a955fe89f48a" />

ICMP covert channel.** The hooked function is `icmp_rcv`, the kernel's ICMP receive handler. Hooking it lets the rootkit inspect incoming ICMP packets for a trigger, giving the attacker a covert channel that never touches a listening port.

### 13. What is the memory address of the centralized callback function? (Format:0x************)

```bash
awk -F'\t' '{print $3}' ftrace.out | grep "0x" | sort -u  
```
<img width="1100" height="79" alt="sherlock-phantom-tasks-13" src="https://github.com/user-attachments/assets/2336e4a3-b404-4654-a85d-a394aac2d12b" />

Callback address.** Every hook points to the same callback, `0xffffc0b3aac0`, which is the central ftrace handler of the rootkit. It sits inside the module's memory range (module base `0xffffc0b35000`, size `0x19000`). The only other value in the column, `0xffff93a8aa20`, is outside that range and belongs to a legitimate kernel ftrace user.

---

### 14. What is the value of the suspicious environment variable which leads to the escalation of privileges?

Finally, we look at the environment of every process with `linux.envars`. Legitimate shell and systemd variables show up many times across the process list, so the odd one out is easiest to spot by counting how often each variable name appears.

```bash
awk -F'\t' 'NR>2{print $4}' envars.out | sort | uniq -c | sort -n
```
<img width="900" height="506" alt="sherlock-phantom-tasks-14-01" src="https://github.com/user-attachments/assets/dad5bb5d-6522-4f0d-8a3a-29bff0b333c5" />
<img width="900" height="275" alt="sherlock-phantom-tasks-14-02" src="https://github.com/user-attachments/assets/72528740-fbec-44f6-8a5f-a5c62c0a0efa" />

Four variable names appear only once: `KEY`, `OPERATOR`, `SYSTEMD_NSS_DYNAMIC_BYPASS` and `SYSTEMD_NSS_RESOLVE_VALIDATE`. The two `SYSTEMD_*` ones are normal systemd variables, `KEY` is generic, and `OPERATOR` is not a standard shell or systemd variable. We pull its value and owning process:

```bash
grep -P "\tOPERATOR\t" envars.out
```
<img width="900" height="67" alt="sherlock-phantom-tasks-14-03" src="https://github.com/user-attachments/assets/96167fba-712e-458c-97b6-50f5783816e0" />

`OPERATOR=access` is set in a `bash` process with PID `2792` (PPID `2774`). It is a different shell from the three reverse-shell PIDs found in Task 8. A custom variable with a plain-word value in an attacker-controlled shell fits a trigger or marker used for the privilege-escalation step.

---


## Attack Chain

1. A rootkit named `singularity` is loaded by PID 2669 about 2,490 seconds after boot. It is unsigned and out-of-tree, so the kernel taints itself.
2. The rootkit unlinks itself from the module list, which hides it from `lsmod`.
3. It installs 82 ftrace hooks routed through a single callback, plus a probe on the `sched_process_fork` tracepoint.
4. The hooks hide files (`getdents*`), hide IPv4 connections (`tcp4_seq_show`) and add an ICMP-based covert channel (`icmp_rcv`).
5. Three bash reverse shells (PIDs 2693, 2695, 2698) connect back to `192.168.200.164:8081`.
6. A separate bash process (PID 2792) carries the anomalous `OPERATOR=access` variable linked to privilege escalation.

## Indicators of Compromise

| Type | Value |
|---|---|
| Kernel module | `singularity` (code size `0x19000`) |
| Taint flags | `OOT_MODULE`, `UNSIGNED_MODULE` |
| C2 IP / port | `192.168.200.164:8081` |
| Victim host | `192.168.200.177` |
| Loader PID | `2669` |
| Reverse-shell PIDs | `2693`, `2695`, `2698` |
| Hooked tracepoint | `sched_process_fork` |
| Rootkit callback | `0xffffc0b3aac0` |
| Environment variable | `OPERATOR=access` (PID `2792`) |

## Plugins Used

| Plugin | Purpose |
|---|---|
| `banners.Banners` | Verify the symbol table matches the image |
| `linux.lsmod.Lsmod` | Normal (visible) loaded modules |
| `linux.malware.hidden_modules.Hidden_modules` | Detect unlinked/hidden kernel modules |
| `linux.kmsg.Kmsg` | Kernel ring buffer (module load messages) |
| `linux.tracing.tracepoints.CheckTracepoints` | Hooked kernel tracepoints |
| `linux.tracing.ftrace.CheckFtrace` | Ftrace-hooked functions (main hook list) |
| `linux.malware.check_syscall.Check_syscall` | Raw syscall table check (clean, as the rootkit uses ftrace) |
| `linux.sockstat.Sockstat` | Per-process sockets (C2 connections) |
| `linux.envars.Envars` | Per-process environment variables |
