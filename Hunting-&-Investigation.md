# Hunting & Investigation
The Hunting Guide for Windows teaches you how to hunt for adversaries, suspicious activities, suspicious processes, and vulnerabilities on the Windows platform using Falcon telemetry in the Falcon Long-Term Repository (LTR)

Falcon LTR contains a suite of powerful search tools that allow you to analyze, explore, and hunt for suspicious or malicious activity in your environment. These tools include the pre-made search dashboards in the various Falcon apps as well as the ability to run custom queries on the LTR Events Search page. This guide focuses mainly on using custom queries to hunt, leveraging the LogScale Platform. 

If at any time you have questions or encounter technical issues not covered in this guide or in the Troubleshooting section, contact Support.

For info about XDR hunting and investigation, see Falcon XDR.

TODO: Add Link to Falcon XDR

# Before you Begin

## System Dependencies
This guide contains information about how to hunt using Falcon and is tailored specifically towards users running the Falcon sensor on Windows devices. However, a lot of the ideas and concepts also apply to users running the Falcon sensor on Mac or Linux. Depending on the sensor platform, however, the names and descriptions of certain events as well as custom query syntax will vary. We recommend that you read and refer to the `Events Data Dictionary` to learn more about specific events and their variations across platforms. The `Events Data Dictionary` also contains additional custom queries not found in this document that could be useful when hunting.


## Browser Dependencies
CrowdStrike currently supports the Google Chrome browser for use with the Falcon web interface. Other browsers might work, but we do not support other browsers at this time.

# Hunting in Falcon LTR

## Overview

Hunting with Falcon LTR is straightforward. By using either the pre-made dashboards and reports or by using custom queries on the Search page, you can search for specific events and data points across one, several, or all hosts running the Falcon sensor in your environment. 

![Search UI](screenshots/search_ui.png)

The data returned in an LTR Events Search query is from the timeframe selected in the Time Filter box in the UI.  Most of the queries you run will need to be narrowed down to a smaller timeframe so that results are usable. You then use your search results to understand and evaluate security events happening in your environment.

![Time Filter](screenshots/time_interval.png)

Before you start hunting with Falcon LTR, however, there are a few concepts and best practices that you should familiarize yourself with, beginning with the queries themselves.

# Best practices

## Write specific queries

All queries in Falcon LTR are powered by the LogScale query language. This document focuses less on teaching you syntax and more on the various behaviors and activities you will be hunting. To learn more about LogScale and LogScale syntax, we recommend that you read the [Official Documentation](https://library.humio.com/).

Even if you aren’t a LogScale expert, this guide makes it easy to understand what each query does and how you can modify queries to get more value out of them. Let’s start with a simple example.

Show me a list of processes that executed from the Recycle Bin for a specific AID

```
#event_simpleName=ProcessRollup2  aid=?aid ImageFileName=/\$Recycle\.Bin/
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(aid, function=stats([collect(ComputerName), collect(SHA256HashData), collect(ImageFileName)]))
```

Most of the queries in this document can simply be copied and pasted into Events Search with minimal modification required by the user. There are two scenarios where the base queries provided will need to be modified by the user:

1. CAPITALIZED_WORDS - These usually indicate things you should change
2. Things with the `?<word>` syntax, like in the above example: `aid=?aid`
* This shorthand creates an input box for ease of entry

![User Entry](screenshots/user_entry.png)

In the example above, you should provide an "agent ID" (or "AID" for short), which is a unique ID given to each Falcon sensor. Adding the AID to the query limits the scope of your query to the sensor with that AID and greatly reduces the time and computational cost of your search.

Thus, the above query might end up looking like this:

```
#event_simpleName=ProcessRollup2  aid=a9e3b67c7883497f6d18fdd1517b177d ImageFileName=/\$Recycle\.Bin/
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(aid, function=stats([collect(ComputerName), collect(SHA256HashData), collect(ImageFileName)]))
```

or:

![Dashboard Entry](screenshots/dashboard_entry.png)

This is just one example, but shows how specificity matters greatly when writing Humio queries. The more specific you can be when writing a query, the fewer results you will have to sort through and the faster the query will run.

Let’s see how a simple query can be made more useful for you with a few simple modifications. Below is an example query that returns a large amount of data and takes a long time to run. This query returns a list of `SuspiciousDnsRequest` events, the domains to which the requests were made, the host names from which the requests were made, and the number of times the requests were made:

```
#event_simpleName=SuspiciousDnsRequest
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupBy(ComputerName, function=collect(DomainName))
```

The amount of results returned by this query and the time that it takes to run make this query difficult to work with. We can fix both of this by making our query more specific.

Let’s start reducing the number of results by limiting the query to a single AID, which would return a list of SuspiciousDnsRequest events that occurred on the host running the Falcon sensor with that particular AID:

```
aid=?aid #event_simpleName=SuspiciousDnsRequest
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupBy(ComputerName, function=collect(DomainName))
```

Next, we can further reduce our results list by specifying a timeframe. Instead of searching across 30 days of data, let’s search for instances of this event in the last 24 hours using the Time Filter from the UI:

```
aid=?aid #event_simpleName=SuspiciousDnsRequest  
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(ComputerName, function=count(DomainName))
```

// TODO: INSERT IMAGE HERE of the Time Filters in the UI

We also know that often times requests made only once or twice instead of dozens of times are often more likely to be suspicious. We can limit our results to a specific number of suspicious requests. In this example, we’ll say that we only want to see domains to which fewer than three suspicious requests were made. We can do this by adding the event count condition:

```
aid=?aid #event_simpleName=SuspiciousDnsRequest  
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(ComputerName, function=count(DomainName))
| _count > 3
```

Alternatively, we could reduce the number of results further by returning only the top 20 or bottom 20 results based on the number of requests made:

```
aid=?aid #event_simpleName=SuspiciousDnsRequest  
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(ComputerName, function=count(DomainName))
| head(20)
```

Bottom 20 results:

```
aid=?aid #event_simpleName=SuspiciousDnsRequest  
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(ComputerName, function=count(DomainName))
| tail(20)
```

It should also be noted that Humio handles special character escaping with standard escaping. For example, if you wanted to enter the path \system32\config\, you would write it and escape the backslashes like so:

```
"\\system32\\config\\"
```

By adding a timeframe, applying limits and filters, and escaping our searches properly, we can easily reduce the results list of our Humio query to a useful, manageable amount of information. This decreases the time and complexity of hunting adversaries in your environment.

## ComputerName Lookups
Falcon LTR includes an FDR package in the Marketplace, which adds a collection of dashboards, saved queries, and scheduled searches. One such saved search generates us a lookup file called `fdr_aidmaster.csv`. This file contains the necessary information to lookup a `ComputerName` from an `aid`. When performing queries, it's best to utilize the `aid` field, and lookup the `ComputerName` when it's needed. For example the following query will collect all `ProcessRollup2` events from a user-provided `aid`, then add the `ComputerName` field by leveraging the lookup file `fdr_aidmaster.csv`.

```
#event_simpleName=ProcessRollup2 aid=?aid 
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false) 
```

In the event you are starting with a `ComputerName`, and need to lookup the `aid`, the `AgentOnline` event is your friend:

```
#event_simpleName=AgentOnline ComputerName=?ComputerName
| sort(@timestamp, order=desc)
| head(5)
| table([@timestamp, aid, ComputerName, aip])
```

The above query returns the 5 most recent `AgentOnline` events which can be useful in the event you have multiple machines with the same hostname. For the purposes of this document, most queries will be executed by leveraging `aid`, and will exclude `ComputerName` lookups. For any query you'd like to add the lookup, add the following line:

```
...
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false) 
```

Also make sure to add `ComputerName` to your output.

## Change views
You can view the results of any event search query with one click. You can choose Events List, Table, or Results Chart. For the purposes of hunting, we recommend using the Raw view to view the raw data. This is also the only way you will be able to access workflows (described later).

// TODO: Add Screenshot here

## Filter out benign data
Hunting with Falcon is all about obtaining meaningful data. Thus, for every query you run, you will most likely want to filter out data that you know is unnecessary. Unnecessary data could be data that is irrelevant to what you are searching for or it could simply be data that you know is benign.

For example, let’s say you are hunting suspicious registry changes.

```
aid=?aid #event_simpleName=Asep*
| groupBy([@timestamp, ComputerName, RegObjectName], limit=max) 
| sort(@timestamp, order=asc)
```

We can make this more meaningful by filtering out a registry object that we know to be benign using the "does not equal" syntax (`!=`). This reduces the amount of results we get and speeds up the time it takes to run the query.

```
aid=?aid #event_simpleName=Asep* RegObjectName!="Value" 
| groupBy([timestamp, ComputerName, RegObjectName], limit=max) 
| sort(timestamp, order=asc)
```

## Use the built-in workflows
TODO: Consider removing this section
The Events Search page has built-in workflows that enable you to quickly and easily run pre-made queries on your search results with the click of a button. This allows you to run powerful queries without writing a single line of Humio syntax.

To see how this works, we’ll run the following example query. This query returns a list of all versions of Microsoft Word that are running on my hosts (removing duplicate entries by `ImageFileName` and `ComputerName`).

```
(#event_simpleName=ProcessRollup* OR #event_simpleName=ImageHash) ImageFileName=/winword\.exe$/i 
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupBy([aid, ComputerName, ImageFileName]) 
```

This query gives us the following results.

// TODO: Add Screenshot of above query

In the screenshot above, we see the raw JSON from a `ProcessRollup2` event in our search results.

Let’s say we now want to see the event associated with the process that spawned this event (the "parent process"). We could write a brand new query. Or, we could use the built-in workflows. Simply click Event Actions below the raw JSON to access the workflow menu for the event:

// TODO: Add Screenshot of above workflows
// TODO: Consider removing this section

Note the number of workflows that are built in. This list will vary depending on the event.

# Hunting queries

Show me any instances of common reconnaissance tools on a host

```
#event_simpleName=ProcessRollup2 aid=?aid
| ImageFileName = /(net|ipconfig|whoami|quser|ping|netstat|tasklist|hostname|at)\.exe$/
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| join({#event_simpleName=UserIdentity aid=?aid | groupby([aid, AuthenticationId, UserName])}, field=AuthenticationId, include=UserName)
| table([ComputerName, UserName, ImageFileName, CommandLine])
```

Show me any BITS transfers (can be used to transfer malicious binaries)

```
#event_simpleName=ProcessRollup2 ImageFileName="*bitsadmin.exe" CommandHistory=/(Transfer|Addfile)/i
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| join({#event_simpleName=UserIdentity | groupby([aid, AuthenticationId, UserName])}, field=AuthenticationId, include=UserName)
| groupby([aid, CommandHistory], function=stats([collect(ComputerName), collect(UserName), collect(ImageFileName), collect(SHA256HashData)]))
```

Show me any powershell.exe downloads

```
#event_simpleName=ProcessRollup2 ImageFileName="*powershell.exe" CommandLine=/(Invoke-WebRequests|Net\.WebClient|Start-BitsTransfer)/i
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| join({#event_simpleName=UserIdentity | groupby([aid, AuthenticationId, UserName])}, field=AuthenticationId, include=UserName)
| table([ComputerName, UserName, ImageFileName, CommandLine])
```
Show me any encoded PowerShell commands

```
#event_simpleName=ProcessRollup2 ImageFileName="*powershell.exe" CommandLine=/(-enc|encoded)/i
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| join({#event_simpleName=UserIdentity | groupby([aid, AuthenticationId, UserName])}, field=AuthenticationId, include=UserName)
| table([ComputerName, UserName, ImageFileName, CommandLine])
```

Show me a list of processes that executed from the Recycle Bin

To see a list of executables running from the Recycle Bin, Falcon provides you a premade report on the Events Search page under Investigate > Hunt > Executables running from Recycle Bin. You can also run the following query.

```
#event_simpleName=ProcessRollup2  aid=?aid ImageFileName=/\$Recycle\.Bin/
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(aid, function=stats([collect(ComputerName), collect(SHA256HashData), collect(ImageFileName)]))
```

Show me a list of processes executing from User Profile file paths

Processes generally shouldn’t be executing from user spaces. These paths cover spaces that are considered to be User Paths.

```
(#event_simpleName=ProcessRollup2 OR #event_simpleName=SyntheticProcessRollup2)
| ImageFileName = /\\Desktop\\/ OR ImageFileName=/\\AppData(\\Local|\\Local\\Temp|\\Roaming)?\\/
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| join({#event_simpleName=UserIdentity | groupby([aid, AuthenticationId, UserName])}, field=AuthenticationId, include=UserName)
| table([ComputerName, UserName, ImageFileName, SHA256HashData])
```

Show me a list of processes executing from browser file paths

Similar to the previous query, processes typically shouldn’t be running from these locations:

```
aid=?aid (#event_simpleName=ProcessRollup2 OR #event_simpleName=SyntheticProcessRollup2) AND (ImageFileName=/.*\\AppData\\Local\\Microsoft\\Windows\\Temporary.Internet.Files\\\w+\.exe|.*\\AppData\\Local\\Mozilla\\Firefox\\Profiles\\\w+\.exe|.*\\AppData\\Local\\Google\\Chrome\\\w+\.exe|.*\\Downloads\\\w+\.exe/i)
| regex(regex="(?<FileName>[^\\/|\\\\]*)$",field=ImageFileName)
| groupBy([aid, ComputerName, UserName, ImageFileName, FileName, SHA256HashData])
```

Show me the responsible process for starting a service

```
TODO: Build this query
```

Show me binaries running as a service that do not originate from “System32”

```
#event_simpleName=ServiceStarted ImageFileName!=/\\System32\\/i 
| table([aid, ServiceDisplayName, ImageFileName, CommandLine, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6], limit=1000)
```

If hunting for anomalous activity, look for services that do not originate from “Windows\System32” location. Remember to escape the directory backslashes (“\”) with another backslash.

Show me an expected service running from an unexpected location

This is similar to the previous query but more specific - this will look for “svchost.exe” running from unexpected locations, such as “C:\Windows\Temp”. You can use any binary name or service of interest to find anomalous behavior. “ServiceDisplayName” can be substituted for “ImageFileName” if you want to hunt on service names instead.

```
#event_simpleName=ServiceStarted ImageFileName=/\\svchost.exe/i ImageFileName!=/\\System32\\/i 
| table([aid, ServiceDisplayName, ImageFileName, CommandLine, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6], limit=1000)
```

Show me a specific service name

Certain malware and adversary tools might run as a service with specific names. To hunt for any of these services names, this query should allow for quick triage.

```
#event_simpleName=ServiceStarted ServiceDisplayName=?service
| table([aid, ServiceDisplayName, ImageFileName, CommandLine, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6], limit=1000)
```

In the table fields, the `ContextTimeStamp` will provide the system time of event creation which will be useful when correlating with the time frame of interest. The `RemoteAddressIP4` will provide the IP address of the remote machine that initiated the request (origin) and `ClientComputerName` will provide the NetBios name of the remote machine.

Show me all CreateService events

The `CreateService` event has been updated in sensor version 2.27 to include the remote IP address (`RemoteAddressIP4`) as well as the hostname (`ClientComputerName`) of the machine that initiated the request. If the data is available, this query will show you the origin of the remote procedure call which could be useful in identifying compromised assets during an intrusion.

```
#event_simpleName=CreateService
| table([aid, ServiceDisplayName, ServiceImagePath, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6 ], limit=1000)
```

Show me non-System32 binaries running as a hosted service

If hunting for anomalous activity, look for services that do not originate from “Windows\System32” location. Remember to escape the directory backslashes (“\”) with another backslash.

```
#event_simpleName=HostedServiceStarted  ImageFileName!=/\\System32\\/i 
| table([aid, ServiceDisplayName, ImageFileName, CommandLine, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6])
```

Show me a list of services that were stopped and on which hosts

```
TODO: Build Query
```

Show me when a specific hosted service has stopped

Use this query to alert on when key services are stopped, such as Windows Firewall (“Base Filtering Engine”) or other security related services.

```
#event_simpleName=HostedServiceStopped ServiceDisplayName=?service
| table([aid, ServiceDisplayName ], limit=1000)
```

# Hunting phishing attacks and malicious attachments
Phishing is an attempt to acquire information such as user names, passwords, and credit card details by masquerading as a trustworthy entity in an electronic communication.

Show me a list of attachments sent from Outlook in the past hour that have a file name of "winword.exe", "excel.exe", or "powerpnt.exe"

```
aid=?aid #event_simpleName=ProcessRollup2 CommandLine=/content.outlook/i 
| ImageFileName =  /(\/|\\)(?<FileName>\w*\.?\w*)$/
| FileName=/(winword|excel|powerpnt)\.exe/i
| CommandLine = /Outlook\\(?<ShortFile>\w*\\.*)$/i 
| $AddComputerName()
| table([@timestamp, aid, TargetProcessId, ComputerName, ShortFile, CommandLine ], limit=1000)
| sort(@timestamp)
```

Show me a list of links opened from Outlook in the last hour (Use Time Filter in UI):

```
TODO: Build Query
```

To further drill down on this activity, choose a workflow from the drop-down menu associated with the `ProcessRollup2` event.
TODO: Change language on this section above.

# Hunting configuration and compliance vulnerabilities
Show me a list of web servers or database processes running under a Local System account

A Local System account is an account that the operating system uses to run a lot of core functionality. As such, a Local System account has far more privileges than a typical user account. If a security adversary compromises a host running as Local System, they could leverage this configuration as an exploit and would not even need to obtain credentials. It’s important to ensure that every host running as Local System should in fact be running with this level of privilege.

```
#event_simpleName=ProcessRollup2 ImageFileName=/(w3wp|sqlservr|httpd|nginx)\.exe/i
| $AddComputerName()
| groupby(aid, function=stats([collect([ComputerName, ImageFileName, CommandLine])]))
```

Show me user accounts added to administrator groups (local or domain)

During an intrusion, it is likely that an adversary will leverage existing user accounts after harvesting their credentials and if these particular accounts need elevated permissions, they will be added to the administrator’s group. This query could also be useful for insider threat activity.

```
TODO: Build Query
```

Show me user accounts created with logon

It might also be useful to audit account creations when hunting for anomalous activity. For example, if you observe administrator accounts created at 0300 local time, that could be a red flag depending on company change control policies.

```
TODO: Build Query
```

Show me the responsible process for the UserAccountCreated event Finally, it might be useful to audit account deletions when hunting for anomalous activity. Like account creations, if the account deletions are observed outside of normal change control times or if the account was recently created, it could be a red flag and an indication of the adversary covering their tracks.

```
TODO: Build Query
```

Show me all versions of a certain piece of software that are running in my environment (such as Adobe Flash, Microsoft Word)

Older versions of common software can contain numerous vulnerabilities. You can search for hosts that are running older versions of software and mitigate the risk of having one of those vulnerabilities exploited. The following query will return the full file path of a specified piece of software which will indicate the software version:

```
(#event_simpleName=*ProcessRollup2 OR #event_simpleName=ImageHash) 
| ImageFileName =  /(\/|\\)(?<FileName>\w*\.?\w*)$/
| FileName=/SOFTWARE-NAME.exe/i
| $AddComputerName()
| groupby(ImageFileName, function=stats([collect([ComputerName])]))
```

Example for Microsoft Word:

```
(#event_simpleName=*ProcessRollup2 OR #event_simpleName=ImageHash) 
| ImageFileName =  /(\/|\\)(?<FileName>\w*\.?\w*)$/
| FileName=/winword.exe/i
| $AddComputerName()
| groupby(ImageFileName, function=stats([collect([ComputerName])]))
```

# Hunting firewall anomalies and vulnerabilities
It could be useful to track firewall rules being added or modified in your environment, especially outside of normal change control hours. The following queries will show you which firewall rules were created and the process responsible. If you’re conducting an investigation on an endpoint where exfiltration of data is suspected, looking for recently added firewall rules might help triage on the adversary’s command and control infrastructure.

Show me all `FirewallSetRule` events

```
#event_simpleName=FirewallSetRule
| table([aid, FirewallRule, RemoteAddressIP4, RemoteAddressIP6], limit=1000)
```

Show me all FirewallSetRule events grouped by host

```
#event_simpleName=FirewallSetRule
| groupBy(aid, function=stats([collect([FirewallRule])]), limit=max)
```

Rules set (with FirewallRule key/value extraction). The following query lists all rules created along with extracting out the key/value pairs from the FirewallRule attribute.

```
#event_simpleName=FirewallSetRule 
| regex(field=FirewallRule, regex="App=(?<App>(.*?))\|", strict=false)
| regex(field=FirewallRule, regex="Active=(?<Active>(.*?))\|", strict=false)
| regex(field=FirewallRule, regex="Profile=(?<Profile>(.*?))\|", strict=false)
| regex(field=FirewallRule, regex="Protocol=(?<Protocol>(.*?))\|", strict=false)
| regex(field=FirewallRule, regex="Dir=(?<Dir>(.*?))\|", strict=false)
| regex(field=FirewallRule, regex="Desc=(?<Desc>(.*?))\|", strict=false)
| regex(field=FirewallRule, regex="Name=(?<Name>(.*?))\|", strict=false)
| table([aid, App, Name, Desc, Active, Dir, Profile, RemoteAddressIP4, RemoteAddressIP6, FirewallRule])
```

Show me the responsible process

```
#event_simpleName=ProcessRollup2
| join({#event_simpleName=FirewallSetRule}, key=ContextProcessId, field=TargetProcessId, include=[FirewallRule, FirewallRuleId])
| table([aid, FirewallRule, FirewallRuleId, ImageFileName, CommandLine])
```

It might also be useful to identify critical firewall rules in your environment and monitor them for deletion (especially outside of normal change control hours). These queries will show you which firewall rule was deleted and the process responsible.

Show me all `FirewallDeleteRule` events

```
#event_simpleName=FirewallDeleteRule
| table([aid, FirewallRule, RemoteAddressIP4, RemoteAddressIP6], limit=1000)
```

Show me all `FirewallDeleteRule` events grouped by hosts

```
#event_simpleName=FirewallDeleteRule
| groupBy(aid, function=stats([collect([FirewallRule])]), limit=max)
```

Show me all responsible processes

```
#event_simpleName=ProcessRollup2
| join({#event_simpleName=FirewallDeleteRule}, key=ContextProcessId, field=TargetProcessId, include=[FirewallRule, FirewallRuleId])
| table([aid, FirewallRuleId, ImageFileName, CommandLine])
```

The `FirewallChangeOption` event indicates that a firewall configuration option has been changed, such as enabling or disabling the firewall. The data will indicate the initial process (command-line tool, custom utility, or GUI application) or remote address/hostname that resulted in this action. It might be useful to see how often this occurs in your environment and by what process. Baselining allows for quicker triage on the edge cases where the activity is not expected.

Show me all `FirewallChangeOption` events (with human-readable profile description)

```
#event_simpleName=FirewallChangeOption
| case {
        FirewallProfile = "0"   | FirewallProfile := "Invalid" ;
        FirewallProfile = "1"   | FirewallProfile := "Domain" ;
        FirewallProfile = "2"   | FirewallProfile := "Standard" ;
        FirewallProfile = "3"   | FirewallProfile := "Public" ;
        * }
| table([aid, FirewallOption, FirewallProfile, FirewallOptionNumericValue, FirewallOptionStringValue])
```

Show me the responsible process for the firewall change

```
#event_simpleName=ProcessRollup2
| join({#event_simpleName=FirewallChangeOption}, key=ContextProcessId, field=TargetProcessId, include=[FirewallOption, FirewallProfile, FirewallOptionNumericValue, FirewallOptionStringValue])
| case {
        FirewallProfile = "0"   | FirewallProfile := "Invalid" ;
        FirewallProfile = "1"   | FirewallProfile := "Domain" ;
        FirewallProfile = "2"   | FirewallProfile := "Standard" ;
        FirewallProfile = "3"   | FirewallProfile := "Public" ;
        * }
| table([aid, ImageFileName, FirewallOption, FirewallProfile, FirewallOptionNumericValue, FirewallOptionStringValue])
```

Show me the responsible process responsible for disabling firewall

```
#event_simpleName=ProcessRollup2
| join({#event_simpleName=FirewallChangeOption FirewallOption=DisableFirewall}, key=ContextProcessId, field=TargetProcessId)
```

# Hunting suspicious network connections
Show me a list of outbound network traffic on non-standard ports

After compromising a host, adversaries will often use FTP or another tool to transfer files and other data to an external host. You can use Falcon to hunt for those connections.

```
aid=?aid #event_simpleName=NetworkConnect* RemotePort=?RemotePort
| cidr(field=RemoteAddressIP4, subnet=["192.0.2.0/24", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "127.0.0.0/8"], negate=true ) 
| $AddComputerName()
| table( [ComputerName, aid, LocalAddressIP4, LocalPort, RemoteAddressIP4, RemotePort])
```

Show me a list of unusual (fewer than 10%) connections to remote ports, excluding a specified port

```
aid=?aid #event_simpleName=NetworkConnect* RemotePort<=PORT
| groupBy([RemotePort], limit=max)
| _count <10
| sort(_count)
```

Show me all networks connections to well-known remote ports, excluding ephemeral ports

```
aid=?aid #event_simpleName=NetworkConnect* RemotePort<=1023
| groupBy([RemotePort], limit=max)
| _count <10
| sort(_count)
```

Show me a list of low-volume domain name requests

Domain names that are commonly looked up will receive many requests. You can hunt for low-volume domain name requests, because this might indicate anomalous behavior and, potentially, suspicious requests. Below is the base query and an example that shows how you should apply filtering to it.

```
aid=?aid #event_simpleName=DnsRequest
| $AddComputerName()
| regex(regex=".*\..*", field=DomainName)
|groupBy([ComputerName, DomainName], limit=max)
|_count <4
```

For example, adding the following would remove all DomainName requests to the top level domain "google.com":

```
aid=?aid #event_simpleName=DnsRequest DomainName!=*google.com
| $AddComputerName()
| regex(regex=".*\..*", field=DomainName)
|groupBy([ComputerName, DomainName], limit=max)
|_count <4
```

Uncommon processes making network connections or DNS Requests

Typically, programs like Notepad and other operating system utilities will not be making network connections. Any such behavior could be suspicious. Given a process name, you can run this query to determine if a process is making network connections or DNS requests:

```
aid=?aid #event_simpleName=DnsRequest
|  join({aid=?aid #event_simpleName=ProcessRollup2 AND ImageFileName=/chrome\.exe/i}, key=TargetProcessId, field=ContextProcessId, mode=inner, include=[CommandLine, ImageFileName])
| $AddComputerName()
| table([@timestamp, aid, ComputerName, timestamp, DomainName, ImageFileName, CommandLine], limit=1000)
```

Example for Notepad:

```
aid=?aid #event_simpleName=DnsRequest
|  join({aid=?aid #event_simpleName=ProcessRollup2 AND ImageFileName=/notepad\.exe/i}, key=TargetProcessId, field=ContextProcessId, mode=inner, include=[CommandLine, ImageFileName])
| $AddComputerName()
| table([@timestamp, aid, ComputerName, timestamp, DomainName, ImageFileName, CommandLine], limit=1000)
```

Uncommon processes making network connections to remote IP addresses on a specific host

```
aid=?aid #event_simpleName=ProcessRollup2
| join({aid=?aid #event_simpleName=NetworkConnectIP4 }, key=ContextProcessId, field=TargetProcessId, include=[RemoteAddressIP4])
| groupBy([aid, ImageFileName, RemoteAddressIP4], function=collect([CommandLine]))
```

Show all Remote Desktop Protocol (RDP) connections observed on a specific host

```
aid=?aid #event_simpleName=UserIdentity LogonType=10
| $AddComputerName()
| table([@timestamp, ComputerName, UserName, UserPrincipal, LogonServer], limit=1000)
```

# Hunting anomalous behavior
Show me processes that only ran a few of times on a specific host

Trusted processes are more likely to run dozens of times on a host. By searching for processes that ran only a few times, you can hunt for anomalous activity that might help spot malicious processes. Adversaries understand the need to avoid using highly visible processes, if they are to stay under the radar.

TODO: Handle missing UserName Field
```
aid=?aid #event_simpleName=*ProcessRollup2
| $AddComputerName()
| groupBy([SHA256HashData, ImageFileName, ComputerName, UserName], limit=max)
| _count <5
| sort(_count)
```

Show me all deleted user accounts

It might be useful to audit account deletions when hunting for anomalous activity. Like account creations, if the account deletions are observed outside of normal change control times or if the account was recently created, it could be a red flag and an indication of the adversary covering their tracks.

```
aid=?aid #event_simpleName=UserAccountDeleted
| table([aid, UserName, UserRid])
```

Hunt for file name or command line arguments matching regex

When an adversary delivers a malicious file to a host, they’ll likely change or vary the file name so that it’s harder for analysts to find. This is a very common tactic used for phishing campaigns. Adversaries will use a different name for each file, but they will still follow some kind of a logical pattern, as the files are likely to be created programmatically. Thus, the file will not have the same name on each host, but we can nevertheless use an expression to hunt for them.

CommandLine query

```
aid=?aid #event_simpleName=*ProcessRollup2
| CommandLine=/YOURVALUEHERE/i 
| ImageFileName=/(\/|\\)(?<FileName>\w*\.?\w*)$/
| $AddComputerName()
| table([aid, ComputerName, UserName, FileName, ImageFileName, CommandLine])
```

FileName query

```
aid=?aid #event_simpleName=*ProcessRollup2
| ImageFileName=/YOURVALUEHERE/i 
| ImageFileName=/(\/|\\)(?<FileName>\w*\.?\w*)$/
| $AddComputerName()
| table([aid, ComputerName, UserName, FileName, ImageFileName, CommandLine])
```

# Hunting anomalies related to scheduled tasks
The following two queries provide examples on how to work with the fields belonging directly to the event or extracting content from a scheduled task's XML content. These queries could be useful in hunting for anomalies within your network. Adversaries use “schtasks.exe” and “at.exe” to schedule the launch of their tools, malware (implants) and scripts on remote machines, which allows them to spread throughout your network and maintain persistence.

Show me `ScheduledTaskRegistered` events by host

```
#event_simpleName=ScheduledTaskRegistered
| groupby([aid, TaskName, TaskExecCommand, TaskAuthor, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6])
```

Show me remote tasks registered by host

```
#event_simpleName=ScheduledTaskRegistered ClientComputerName=*
| groupby([aid, TaskName, TaskExecCommand, TaskAuthor, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6])
```

It might also be worthwhile to monitor scheduled tasks that are deleted outside of normal change windows based on your company's policies.

Show me `ScheduledTaskDeleted` events by host

```
#event_simpleName=ScheduledTaskDeleted
| $AddComputerName()
| groupBy(aid, function=stats([collect([ TaskName, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6 ])]))
```

Show me remote tasks deleted by host

```
#event_simpleName=ScheduledTaskDeleted ClientComputerName=* 
| groupBy(aid, function=stats([collect([ TaskName, ClientComputerName, RemoteAddressIP4, RemoteAddressIP6 ])]))
```

Scheduled tasks can be configured to run under many conditions, including:

* At log on
* At startup
* At a specific time
* On a schedule
* On an event
* On idle

More information can be found here: Trigger Types (MSDN)

Show me events triggered at log on

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| Trigger := Task.Triggers.LogonTrigger
| Trigger=* // Remove this line if you don't care if it's empty
| $AddComputerName()
| table([aid, ComputerName, Trigger, TaskXml])
```

Show me events triggered at startup

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| Trigger := Task.Triggers.BootTrigger
| Trigger=* // Remove this line if you don't care if it's empty
| $AddComputerName()
| table([aid, ComputerName, Trigger, TaskXml])
```

Show me events triggered at a specific time

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| Trigger := Task.Triggers.TimeTrigger
| Trigger=* // Remove this line if you don't care if it's empty
| $AddComputerName()
| table([aid, ComputerName, Trigger, TaskXml])
```

Show me events that are scheduled

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| Trigger := Task.Triggers.CalendarTrigger
| Trigger=* // Remove this line if you don't care if it's empty
| $AddComputerName()
| table([aid, ComputerName, Trigger, TaskXml])
```

Show me events triggered on an event

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml, strict=true)
| Trigger := Task.Triggers.EventTrigger
| Trigger=* // Remove this line if you don't care if it's empty
| $AddComputerName()
| table([aid, ComputerName, Trigger, TaskXml])
```

Show me tasks scheduled by logon type

The logon type sets the logon method to run the tasks. More information is available under LogonTypes (MSDN)

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| LogonType := Task.Principals.Principal.LogonType
| LogonType=* // Remove this line if you don't care if it's empty
| $AddComputerName()
| table([aid, ComputerName, LogonType, TaskXml])
```

Show me tasks scheduled by user ID

UserID is either an in-built Windows SID or username in the format \

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| UserId := Task.Principals.Principal.UserId
| $AddComputerName()
| table([aid, ComputerName, UserId, TaskXml])
```

Show me tasks scheduled by run level

The RunLevel specifies the privilege level required to run the tasks. More information is available under RunLevel (MSDN)

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| RunLevel := Task.Principals.Principal.RunLevel
| RunLevel=*
| $AddComputerName()
| table([aid, ComputerName, RunLevel, TaskXml])
```

Show me tasks scheduled with ComHandler

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| ClassId := Task.Actions.ComHandler.ClassId
| ClassId=*
| $AddComputerName()
| table([aid, ComputerName, ClassId, TaskXml])
```

Show me hidden scheduled tasks

```
#event_simpleName=ScheduledTaskRegistered
| parseXml(TaskXml)
| Hidden := Task.Settings.Hidden 
| Hidden=/true/i
| $AddComputerName()
| table([aid, ComputerName, Hidden, TaskXml])
```

# Hunting suspicious registry changes
The Windows registry is a hierarchical database that stores the values of variables in Windows and the applications and services that run on Windows. The operating system and other programs also use the registry to store data about users and about the current configuration of the system and its components. Most end users never need to view or edit the registry. The administrative tools and Windows interface enable users to safely change their preferences and the services and features of the operating system. However, in rare instances, the only way to change an operating system variable is by editing the registry. Thus, because the registry contains sensitive, protected information about users and the host’s configuration, it is a common target of security adversaries.

```
#event_simpleName=Asep*
| $AddComputerName()
| table([timestamp, aid, ComputerName, RegObjectName], limit=1000) 
| sort(timestamp, order=desc)
```

We recommend using filters when running this query, which are explained in the `Best Practices` section at the beginning of this document.

TODO: Link to Best Practices Section above

Show me persistence (Run Key)

This query will allow you to hunt on persistence set using Run keys from a remote machine. This activity might be an indicator of attack as the adversary would likely be attempting to establish and maintain control on the target host. The `RemoteAddressIP4` and `ClientComputerName` if present will yield where the origin of the activity.

```
TODO: Build Query
```

# Hunting Java malware, trojans, and exploits
## Hunting Java malware/trojans
Show me DNS requests spawning from javaw.exe process (beaconing):

TODO: Handle Userinfo File below.
```
#event_simpleName=DnsRequest
| join({#event_simpleName=ProcessRollup2 AND ImageFileName=/powershell\.exe/i}, key=TargetProcessId, field=ContextProcessId, mode=inner, include=[CommandLine, ImageFileName])
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| match(file="fdr_userinfo.csv", field=ComputerName, include=UserName, ignoreCase=true, strict=false)
| table([@timestamp, aid, ComputerName, timestamp, DomainName, ImageFileName, CommandLine], limit=1000)
```

Show me .JAR files written to %AppData%

```
#event_simpleName=JarFileWritten TargetFileName=/\\AppData\\/i
| $AddComputerName()
| table([aid, ComputerName, @timestamp, TargetFileName, SHA256HashData])
```

Show me .JAR files executed from %AppData*

```
#event_simpleName=ProcessRollup2 ImageFileName=/javaw.exe/i CommandLine=/appdata/i
| $AddComputerName()
| table([event_simpleName, aid, ComputerName, @timestamp, TargetFileName, SHA256HashData])
```

Show me ASEP for Java executables

```
#event_simpleName=AsepValueUpdate RegObjectName=/.*\\Run/i (RegValueName=/.*\.jar/i OR ImageFileName=/.*\.jar/i OR CommandLineParameters=/.*\.jar/i) 
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| match(file="fdr_userinfo.csv", field=ComputerName, include=UserName, ignoreCase=true, strict=false)
| table([@timestamp, #event_simpleName, aid, ComputerName,  ContextImageFileName, RegPostObjectName, RegObjectName, RegStringValue, RegValueName, CommandLineParameters, ImageFileName], limit=1000)
| sort(@timestamp, order=desc)
```

## Hunting Java exploits:
Show me the Java.exe process writing executable files:

This query is used exclusively for portable executable files.

```
#event_simpleName=PeFileWritten
| join({#event_simpleName=ProcessRollup2 AND ImageFileName=/powershell\.exe/i}, key=TargetProcessId, field=ContextProcessId, include=[CommandLine, ImageFileName, Sha256HashData])
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| match(file="fdr_userinfo.csv", field=ComputerName, include=UserName, ignoreCase=true, strict=false)
| table([@timestamp, cid, aid, Customer, ComputerName, #event_simpleName, UserName, ImageFileName, CommandLine, TargetFileName, FileName, MD5HashData, SHA256HashData, CommandHistory], limit=1000)
```

This `NewExecutableWritten` event is generated when an executable file extension is written, whether or not it is truly an executable file type. Any file that ends with a known executable file extension (such as .exe, .bat, .scr) generates this event.

TODO: Update the missing fields
```
#event_simpleName = NewExecutableWritten
| join({#event_simpleName=ProcessRollup2 AND ImageFileName=/powershell\.exe/i}, key=TargetProcessId, field=ContextProcessId, include=[CommandLine, ImageFileName, Sha256HashData])
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| match(file="fdr_userinfo.csv", field=ComputerName, include=UserName, ignoreCase=true, strict=false)
| table([@timestamp, cid, aid, Customer, ComputerName, #event_simpleName, UserName, ImageFileName, CommandLine, TargetFileName, FileName, MD5HashData, SHA256HashData, CommandHistory])
```

Hunt for child process of "whoami" spawning underneath Java.exe process:

You can substitute "whoami" for any recon commands:

```
#event_simpleName=ProcessRollup2 ImageFileName=/java\.exe/i
| join({#event_simpleName=ProcessRollup2 AND ImageFileName=/whoami\.exe/i}, key=ParentProcessId, field=TargetProcessId)
| join({#event_simpleName=CommandHistory}, key=TargetProcessId, field=ParentProcessId, include=[CommandHistory])
| $AddComputerName()
| table([@timestamp, cid, aid, Customer, ComputerName, #event_simpleName, UserName, ImageFileName, CommandLine, TargetFileName, FileName, MD5HashData, SHA256HashData, CommandHistory], limit=1000)
| sort(@timestamp)
```

# Walkthroughs

TODO: This section