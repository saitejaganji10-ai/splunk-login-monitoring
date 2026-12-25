# Searches used

Run these in Splunk over **Last 7 days**, or a longer range if the sample logs are older.

## Accounts with the most failed logons

```
index=wineventlog EventCode=4625 | stats count BY user | sort -count | head 10
```

## Brute force: 10 or more failures from one source on one account in 10 minutes

```
index=wineventlog EventCode=4625 | bin _time span=10m | stats count BY _time src user | where count>=10
```

## Password spray: one source failing on 8 or more accounts in 10 minutes

```
index=wineventlog EventCode=4625 | bin _time span=10m | stats dc(user) AS accounts BY _time src | where accounts>=8
```

## Lateral movement: where the cracked account was used

```
index=wineventlog src="10.10.20.27" user="k.patel" | table _time EventCode action user dest | sort _time
```

## New account made administrator

```
index=wineventlog EventCode IN (4720, 4732) | table _time EventCode actor user member_sid Group_Name dest | sort _time
```
