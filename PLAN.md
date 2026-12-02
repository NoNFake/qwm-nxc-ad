src/index.ts используется один и тот же каркас:

define({ id, effect: Effect.fn(...) }) из @opencode/plugin/effect/plugin
ctx.tool.transform((editor) => editor.add({ name, description, input, output, execute }))
ctx.session.hook("context", ...) — короткий системный промпт, когда и как вызывать тул.
Запись находок в ~/.fuckcode/pentest-evidence/evidence.db (таблица findings), чтобы всё сразу появлялось в /findings и report_gen.


nxc-ad (NetExec) — опционально, только под AD

Промпт:


  

  

For Active Directory / internal network enumeration (SMB, LDAP, WinRM, Kerberos), prefer nxc_run over raw cme/smbclient calls. It runs NetExec and parses shares, users, signing status, and pwned hosts into evidence.db.


  

Что внутри:


  

  
Параметры: { protocol: "smb" | "ldap" | "winrm" | "kerberos", target: string, user?: string, password?: string, hash?: string, args?: string[] }.

  
Запускает nxc <protocol> <target> ... --log <tmp> (проверяя target по pentest.scope.cidrs).

  
Парсит статусы ([+], [-], Pwn3d!, signing:False, доступные шары READ/WRITE) и пишет в evidence.db.

  

Как работает на деле:


  

  
Внутренняя сеть, в /scope добавлена подсеть 10.10.0.0/24.

  
Агент вызывает nxc_run({ protocol: "smb", target: "10.10.0.0/24" }).

  
Сразу получает структурированный список хостов без SMB signing, доступных шар и валидных кредов — всё автоматически попадает в evidence.db и отчёт report_gen.
