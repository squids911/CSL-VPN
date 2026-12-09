# Закрепление Windows-зависимостей

При подготовке сборки закреплены SHA-256 конкретных файлов в
`packaging/windows/deps.json` и `client/cslvpn_client/windows_dependencies.py`.
Автотест требует совпадения двух источников. Изменять URL и хеш нужно вместе,
после отдельной проверки нового upstream-файла.

- WireGuard Windows x64 0.5.3: `76fcec042c5989c5b816cd32eaed1e5b1c3b998a4b1c9eca55f299e3314ef7e4`.
  Хеш скачанного файла с `download.wireguard.com` совпал с записью
  [winget manifest 0.5.3](https://github.com/microsoft/winget-pkgs/blob/master/manifests/w/WireGuard/WireGuard/0.5.3/WireGuard.WireGuard.installer.yaml).
- SoftEther VPN Client 4.44 build 9807: `ab006331f1f646bc319585088239d55bc54ecde5c269009268e9598307da7a44`.
  Хеш файла, полученного из официального GitHub Release проекта, совпал с
  [независимо опубликованным хешем](https://softether-vpn.en.lo4d.com/virus-malware-tests).

Release-сборка требует оба файла и сверяет загруженные и кэшированные копии;
GUI сверяет файл перед запуском. Windows smoke использует только синтетические
данные. Совпадение хеша не подтверждает доверие к исходной точке закрепления,
подпись установщика или неизменность файлов во время выполнения другим
процессом того же пользователя. Authenticode, безопасность всей цепочки сборки
и подпись собственного Setup остаются отдельными условиями релиза.
