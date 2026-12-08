# HTB Sherlock Baggage Writeup

- **Platform:** Hack The Box – Sherlocks
- **Sherlock:** Baggage
- **Prepared by:** `Risma Fareedh`
- **Sherlock Author:** `CyberJunkie`
- **Difficulty:** `Very Easy`

<img width="1326" height="597" alt="solved-baggage" src="https://github.com/user-attachments/assets/a5fec58a-19a0-487c-b962-b710385ead1c" />

---

## Description

This Sherlock provides players with an opportunity to analyze **Shellbag** artifacts. Shellbags can be used to find evidence of folder access by a specific user, access to network shares, and navigation of archive file contents. This information can be leveraged during investigations to identify potential data access, data staging, and data exfiltration attempts.

## Artifacts Provided

`Baggage.zip` – password-protected archive (HTB default password: `hacktheblue`); After extraction, the two registry hives that matter are:

| Hive | Path |
|------|------|
| `UsrClass.dat` | `Baggage\C\Users\steve\AppData\Local\Microsoft\Windows\UsrClass.dat` |
| `NTUSER.DAT` | `Baggage\C\Users\steve\NTUSER.DAT` |

## Skills Learnt

- Windows Shellbag forensics
- Registry hive analysis (offline)
- Tracking folder and archive access
- Identifying data staging and exfiltration activity
- Timeline reconstruction

## Tools Used

- **ShellBags Explorer (GUI)** v2026.5.0 by Eric Zimmerman

---

## Background: What are Shellbags?

Whenever a user browses a folder in Windows Explorer, Windows stores that folder's view settings (icon size, sort order, window position) in the registry. These records are called **Shellbags**, and they persist even after the folder, file, or external drive has been deleted or disconnected. For an investigator, this means they prove that a specific user **browsed** a location, including:

- Local folders
- Network shares (UNC paths)
- Contents of ZIP archives opened through Explorer
- Removable media

Shellbag data is split across two hives:

| Hive | What it mostly holds |
|------|----------------------|
| `UsrClass.dat` | Local folders, ZIP archive contents, removable devices |
| `NTUSER.DAT` | Remote locations such as network shares, plus some other shell items |

> **Note:** ShellBags Explorer has a **Last Interacted** timestamp (derived from the registry key's last write time). That is the timestamp used for the time-based answers below. The *Created / Modified / Accessed* columns are metadata of the **target** file or folder and are not the same thing.

---

## Initial Analysis

### 1. Downloading the tool

ShellBags Explorer was downloaded from Eric Zimmerman's tools page: <https://ericzimmerman.github.io/#forensic-tools>

<img width="1093" height="679" alt="1 download-shellbagexplorer" src="https://github.com/user-attachments/assets/9751865e-d616-4923-9a0f-ab197933d2f4" />


### 2. Loading the offline hive

Since we are analysing evidence collected from another machine, we use **File → Load offline hive** (`Ctrl+O`) rather than "Load active registry".

<img width="1366" height="479" alt="2 open-shellbagexplorer" src="https://github.com/user-attachments/assets/ad852d7d-d8ea-4b53-93d8-3cd2f63ea137" />

The first hive loaded is `UsrClass.dat`. The `.LOG1` and `.LOG2` transaction logs sit next to the hive, so keep them in the same folder when loading.

<img width="1366" height="336" alt="3" src="https://github.com/user-attachments/assets/37211e6b-df4d-4020-a79e-281efe4cd799" />

### 3. Overview of the folder tree

Once loaded, the left pane shows the folder hierarchy the user browsed. Already we can see several interesting entries: `1.zip` in Downloads, `OT Station 3 internal VPN`, `Engineers Tab`, `OnePassword MasterPass` in Documents, and `a` / `a.zip` in Pictures.

<img width="1366" height="277" alt="4" src="https://github.com/user-attachments/assets/24acc475-9a27-4b8b-86ad-0b4cfae66115" />

---

## Questions

### Task 1: What was the name of the archive file downloaded by the compromised account?

Expanding **Desktop → This PC → Downloads**, we find a ZIP file. Selecting it shows the absolute path `Desktop\This PC\Downloads\1.zip`.

The same shellbag also shows that the attacker **browsed inside the archive** (shell type: *Zip file contents*), with the inner folder `1` visible at `Downloads\1.zip\1`.

| Field | Value |
|-------|-------|
| Absolute path | `Desktop\This PC\Downloads\1.zip` |
| Created on | 2025-09-03 07:25:48 |
| Modified on | 2025-09-03 07:26:04 |
| Last interacted | 2025-09-03 07:26:18.855 |

<img width="1366" height="732" alt="task1" src="https://github.com/user-attachments/assets/b8889420-72bb-4154-97ef-d1ba15a16ebd" />

---

### Task 2: What was the name of the utility brought in by the attacker to search for sensitive data?

Browsing the contents of `1.zip` caused Windows to extract it to a temp location. Under **Shared Documents Folder (Users Files) → AppData → Local → Temp → Temp1_1.zip → 1**, we find the utility inside the archive:

```
Desktop\Shared Documents Folder (Users Files)\AppData\Local\Temp\Temp1_1.zip\1\Everything-1.4.1.1028.x64.zip
```

This is **Everything**, a very fast file-search tool that indexes every file on the disk. It is a common choice for an attacker who wants to quickly locate sensitive data.

| Field | Value |
|-------|-------|
| Name | `Everything-1.4.1.1028.x64.zip` |
| Created on | 2025-09-03 07:15:24 |
| Modified on | 2025-09-03 07:26:24 |
| Last interacted | 2025-09-03 07:28:17.799 |

<img width="1366" height="737" alt="task2" src="https://github.com/user-attachments/assets/a0616c7f-5c2c-49db-8919-35e57013a6be" />

---

### Task 3: The attacker navigated the filesystem and found sensitive files used by the victim in their day-to-day work. When was the VPN folder accessed by the attacker?

Under **Desktop → This PC → Documents**, there are three interesting folders:

- `OT Station 3 internal VPN`
- `Engineers Tab`
- `OnePassword MasterPass`

Selecting `OT Station 3 internal VPN` shows when the attacker last interacted with it.

| Field | Value |
|-------|-------|
| Absolute path | `Desktop\This PC\Documents\OT Station 3 internal VPN` |
| Last interacted | **2025-09-03 07:31:05.130** |

<img width="1366" height="735" alt="task3" src="https://github.com/user-attachments/assets/887e3499-134a-483b-8b45-404163e7b53c" />

---

### Task 4: What was the name of the directory containing the victim's passwords?

In the same `Documents` folder, the directory `OnePassword MasterPass` stores the victim's password manager master password.

| Field | Value |
|-------|-------|
| Absolute path | `Desktop\This PC\Documents\OnePassword MasterPass` |
| MRU position | 2 |
| First interacted | 2025-09-03 07:28:49.014 |

<img width="1366" height="737" alt="task4" src="https://github.com/user-attachments/assets/66025a02-760d-4d07-9a99-4519d63578fc" />

---

### Task 5: The attacker also accessed a network share to pillage network data. What is the UNC path?

Under **Desktop → Computers and Devices → Prod-ns-2**, we find a network location (shell type: *Network location*).

| Field | Value |
|-------|-------|
| Absolute path | `Desktop\Computers and Devices\Prod-ns-2\Prod-ns-2\prodshare` |
| Registry key | `BagMRU\3\0-0` |
| Last interacted | 2025-09-03 07:32:23.750 |

<img width="1366" height="737" alt="task5-task6" src="https://github.com/user-attachments/assets/2cba3fb1-1f50-474e-88bb-0ecaea89c846" />

---

### Task 6: When is the dam construction planned?

Inside the network share `\\Prod-ns-2\prodshare`, the attacker browsed a single directory named **`Construction 2027`**.

---

### Task 7: What was the name of the archive file present on the network share?

The archive file's shellbag is not in `UsrClass.dat`. Network share activity is stored in **`NTUSER.DAT`**, so we load that hive instead (`File → Load offline hive`):

```
Baggage\C\Users\steve\NTUSER.DAT
```
<img width="1366" height="337" alt="task7-1" src="https://github.com/user-attachments/assets/c6b4b5bf-ff66-41ad-8d42-c6febe05dcfd" />

Expanding **Computers and Devices → Prod-ns-2 → \\Prod-ns-2\prodshare → Construction 2027**, we find the ZIP file.

| Field | Value |
|-------|-------|
| Name | `Dam Construction Engineer Plans.zip` |
| Absolute path | `Desktop\Computers and Devices\Prod-ns-2\Prod-ns-2\prodshare\Construction 2027\Dam Construction Engineer Plans.zip` |
| Registry key | `BagMRU\0\0\0\0-0` |
| Created on | 2025-09-03 07:00:04 |
| Modified on | 2024-02-16 12:35:02 |

<img width="1366" height="735" alt="task7-task8" src="https://github.com/user-attachments/assets/d46cef50-921f-44d5-812d-b1cbab0a1dbc" />

---

### Task 8: When was the archive file from the network share accessed?

From the same shellbag entry, the **Last interacted with** timestamp is `2025-09-03 07:34:04.048`.

---

### Task 9: The attacker created a staging folder to prepare for collection and exfiltration. What is the full path of the staging folder?

Switching back to `UsrClass.dat` and expanding **Desktop → This PC → Pictures**, there are two entries that stand out: a folder named **`a`** and an archive named **`a.zip`**. The `Pictures` known folder maps to the user's profile, so the staging folder is:

```
C:\users\Steve\Pictures\a
```

This is a typical staging pattern: create a short, unremarkable folder, copy the stolen data into it, then compress it.

<img width="1366" height="737" alt="task9-task10" src="https://github.com/user-attachments/assets/c9679808-10aa-4a36-bb8a-d7afd3428137" />

---

### Task 10: The attacker compressed the staging folder to prepare the data for exfiltration. When was the exfiltration archive file accessed?

Selecting `a.zip` under `Pictures` gives us the access time of the exfiltration archive.

| Field | Value |
|-------|-------|
| Absolute path | `Desktop\This PC\Pictures\a.zip` |
| Registry key | `BagMRU\1\2-1` |
| Created on | 2025-09-03 07:34:24 |
| Modified on | 2025-09-03 07:34:26 |
| Last interacted | **2025-09-03 07:34:30.081** |

---

## Attack Timeline (UTC, 2025-09-03)

| Time | Event | Source hive |
|------|-------|-------------|
| 07:25:48 | `1.zip` created in Downloads | UsrClass.dat |
| 07:26:18 | Attacker browses inside `1.zip` | UsrClass.dat |
| 07:28:17 | `Everything-1.4.1.1028.x64.zip` accessed (search utility) | UsrClass.dat |
| 07:28:49 | `OnePassword MasterPass` folder first accessed | UsrClass.dat |
| 07:31:05 | `OT Station 3 internal VPN` folder accessed | UsrClass.dat |
| 07:32:23 | Network share `\\Prod-ns-2\prodshare` accessed | UsrClass.dat |
| 07:34:04 | `Dam Construction Engineer Plans.zip` accessed on the share | NTUSER.DAT |
| 07:34:24 | `a.zip` created in Pictures (staging folder `a` compressed) | UsrClass.dat |
| 07:34:30 | `a.zip` accessed (exfiltration archive) | UsrClass.dat |

**Summary of the intrusion:** The attacker downloaded `1.zip` and used it to bring in the *Everything* search utility. They then browsed the victim's `Documents` folder (VPN details and a password manager master password), connected to the network share `\\Prod-ns-2\prodshare`, and opened `Dam Construction Engineer Plans.zip` in the `Construction 2027` folder. Finally, they staged the data in `C:\Users\Steve\Pictures\a` and compressed it into `a.zip` for exfiltration, all within roughly nine minutes.

---

## Key Takeaways

- Shellbags prove **folder browsing**, even if the folders or files no longer exist.
- Browsing inside a ZIP in Explorer leaves shellbag entries, which reveals what was in the archive.
- Always check **both** `UsrClass.dat` and `NTUSER.DAT`; network share activity may only appear in `NTUSER.DAT`.
- The **Last Interacted** timestamp is the registry write time, not the file's own timestamp.
- Short, odd folder names like `a` and `a.zip` in user folders such as `Pictures` are classic **staging** indicators.
