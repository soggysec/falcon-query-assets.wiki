# Hunting & Investigation
The Hunting Guide for Windows teaches you how to hunt for adversaries, suspicious activities, suspicious processes, and vulnerabilities on the Windows platform using Falcon.

Falcon contains a suite of powerful search tools that allow you to analyze, explore, and hunt for suspicious or malicious activity in your environment. These tools include the pre-made search dashboards in the various Falcon apps as well as the ability to run custom queries on the Events Search page in the Investigate App. This guide focuses mainly on using custom queries to hunt, but will also direct you to use Falcon's pre-made dashboards when it makes most sense.

If at any time you have questions or encounter technical issues not covered in this guide or in the Troubleshooting section, contact Support.
For info about XDR hunting and investigation, see Falcon XDR.

# Before you Begin

## System Dependencies
This guide contains information about how to hunt using Falcon and is tailored specifically towards users running the Falcon sensor on Windows devices. However, a lot of the ideas and concepts also apply to users running the Falcon sensor on Mac or Linux. Depending on the sensor platform, however, the names and descriptions of certain events as well as custom query syntax will vary. We recommend that you read and refer to the Events Data Dictionary to learn more about specific events and their variations across platforms. The Events Data Dictionary also contains additional custom queries not found in this document that could be useful when hunting.


## Browser Dependencies
CrowdStrike currently supports the Google Chrome browser for use with the Falcon web interface. Other browsers might work, but we do not support other browsers at this time.

# Hunting with Humio

## Overview

Hunting with Falcon is straightforward. By using either the pre-made dashboards and reports or by using custom queries on the Events Search page, you can search for specific events and data points across one, several, or all hosts running the Falcon sensor in your environment. The data returned in an Events Search query is from the last 30 days of sensor activity, though most of the queries you run will need to be narrowed down to a smaller timeframe so that results are usable. You then use your search results to understand and evaluate security events happening in your environment.

// TODO: INSERT IMAGE HERE //

Before you start hunting with Falcon, however, there are a few concepts and best practices that you should familiarize yourself with, beginning with the queries themselves.

# Best practices

## Write specific queries

All queries in Humio are powered by the Humio query language. This document focuses less on teaching you Humio syntax and more on the various behaviors and activities you will be hunting. To learn more about Humio and Humio syntax, we recommend that you read the Official Humio Documentation.

Even if you aren’t a Humio expert, this guide makes it easy to understand what each query does and how you can modify queries to get more value out of them. Let’s start with a simple example.

Show me a list of processes that executed from the Recycle Bin for a specific AID

```spl
#event_simpleName=ProcessRollup2  aid=?aid ImageFileName=/\$Recycle\.Bin/
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(aid, function=stats([collect(ComputerName), collect(SHA256HashData), collect(ImageFileName)]))
```

Most of the queries in this document can simply be copied and pasted into Events Search with minimal modification required by the user. However, when you see capitalized values, you will need to provide a value before you can run the query.

In the example above, you should provide an "agent ID" (or "AID" for short), which is a unique ID given to each Falcon sensor. Adding the AID to the query limits the scope of your query to the sensor with that AID and greatly reduces the time and computational cost of your search.

Thus, the above query might end up looking like this:

```spl
#event_simpleName=ProcessRollup2  aid=a9e3b67c7883497f6d18fdd1517b177d ImageFileName=/\$Recycle\.Bin/
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(aid, function=stats([collect(ComputerName), collect(SHA256HashData), collect(ImageFileName)]))
```

// TODO: ADD A SCREENSHOT of DASHBOARD Input version

Using the AID in this fashion is just one way to drill down to a specific host. You can also use host name (`ComputerName="foo"`) in the same fashion.

// TODO: ADD DESCRIPTION OF HOW TO DO `ComputerName` Lookup

This is just one example, but shows how specificity matters greatly when writing Humio queries. The more specific you can be when writing a query, the fewer results you will have to sort through and the faster the query will run.

Let’s see how a simple query can be made more useful for you with a few simple modifications. Below is an example query that returns a large amount of data and takes a long time to run. This query returns a list of `SuspiciousDnsRequest` events, the domains to which the requests were made, the host names from which the requests were made, and the number of times the requests were made:

```spl
#event_simpleName=SuspiciousDnsRequest
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupBy(ComputerName, function=collect(DomainName))
```

The amount of results returned by this query and the time that it takes to run make this query difficult to work with. We can fix both of this by making our query more specific.

Let’s start reducing the number of results by limiting the query to a single AID, which would return a list of SuspiciousDnsRequest events that occurred on the host running the Falcon sensor with that particular AID:

```spl
aid=?aid #event_simpleName=SuspiciousDnsRequest
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupBy(ComputerName, function=collect(DomainName))
```

Next, we can further reduce our results list by specifying a timeframe. Instead of searching across 30 days of data, let’s search for instances of this event in the last 24 hours using the Time Filter from the UI:

```spl
aid=?MyAid #event_simpleName=SuspiciousDnsRequest  
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(ComputerName, function=count(DomainName))
```

// TODO: INSERT IMAGE HERE of the Time Filters in the UI

We also know that often times requests made only once or twice instead of dozens of times are often more likely to be suspicious. We can limit our results to a specific number of suspicious requests. In this example, we’ll say that we only want to see domains to which fewer than three suspicious requests were made. We can do this by adding the event count condition:

```spl
aid=?MyAid #event_simpleName=SuspiciousDnsRequest  
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(ComputerName, function=count(DomainName))
| _count > 3
```

Alternatively, we could reduce the number of results further by returning only the top 20 or bottom 20 results based on the number of requests made:

```spl
aid=?MyAid #event_simpleName=SuspiciousDnsRequest  
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(ComputerName, function=count(DomainName))
| head(20)
```

Bottom 20 results:

```spl
aid=?MyAid #event_simpleName=SuspiciousDnsRequest  
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| groupby(ComputerName, function=count(DomainName))
| tail(20)
```

It should also be noted that Humio handles special character escaping with standard escaping. For example, if you wanted to enter the path \system32\config\, you would write it and escape the backslashes like so:

```spl
"\\system32\\config\\"
```

By adding a timeframe, applying limits and filters, and escaping our searches properly, we can easily reduce the results list of our Humio query to a useful, manageable amount of information. This decreases the time and complexity of hunting adversaries in your environment.

# Use Smart Mode
In Events Search, there are different search types available to you. When hunting, we recommend use Smart Mode to search, as this is the fastest search mode.

# Change views
You can view the results of any event search query with one click. You can choose Events List, Table, or Results Chart. For the purposes of hunting, we recommend using the Raw view to view the raw data. This is also the only way you will be able to access workflows (described later).

// TODO: Add Screenshot here

# Filter out benign data
Hunting with Falcon is all about obtaining meaningful data. Thus, for every query you run, you will most likely want to filter out data that you know is unnecessary. Unnecessary data could be data that is irrelevant to what you are searching for or it could simply be data that you know is benign.

For example, let’s say you are hunting suspicious registry changes.

```spl
aid=my-aid #event_simpleName=Asep*
| groupBy([timestamp, ComputerName, RegObjectName], limit=max) 
| sort(timestamp, order=asc)
```

We can make this more meaningful by filtering out a registry object that we know to be benign using the "does not equal" syntax (`!=`). This reduces the amount of results we get and speeds up the time it takes to run the query.

```spl
aid=my-aid #event_simpleName=Asep* RegObjectName!="Value" 
| groupBy([timestamp, ComputerName, RegObjectName], limit=max) 
| sort(timestamp, order=asc)
```

# Use the built-in workflows
TODO: Consider removing this section
The Events Search page has built-in workflows that enable you to quickly and easily run pre-made queries on your search results with the click of a button. This allows you to run powerful queries without writing a single line of Humio syntax.

To see how this works, we’ll run the following example query. This query returns a list of all versions of Microsoft Word that are running on my hosts (removing duplicate entries by `ImageFileName` and `ComputerName`).

```spl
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

```spl
#event_simpleName=ProcessRollup2 aid=?MyAid
| ImageFileName = /(net|ipconfig|whoami|quser|ping|netstat|tasklist|hostname|at)\.exe$/
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| join({#event_simpleName=UserIdentity aid=?MyAid | groupby([aid, AuthenticationId, UserName])}, field=AuthenticationId, include=UserName)
| table([ComputerName, UserName, ImageFileName, CommandLine])
```

Show me any BITS transfers (can be used to transfer malicious binaries)

```spl
#event_simpleName=ProcessRollup2 ImageFileName="*bitsadmin.exe" CommandHistory=/(Transfer|Addfile)/i
| match(file="fdr_aidmaster.csv", field=aid, include=ComputerName, ignoreCase=true, strict=false)
| join({#event_simpleName=UserIdentity | groupby([aid, AuthenticationId, UserName])}, field=AuthenticationId, include=UserName)
| groupby([aid, CommandHistory], function=stats([collect(ComputerName), collect(UserName), collect(ImageFileName), collect(SHA256HashData)]))
```
