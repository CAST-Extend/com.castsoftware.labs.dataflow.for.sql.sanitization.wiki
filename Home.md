Welcome to the com.castsoftware.labs.dataflow.for.sql.sanitization wiki!
>Warning: The Extension described in this document is delivered as-is. This Extension is made available by CAST User Community and governed by Open Source License. Please consider all necessary steps to validate and to test the Extension in your environment before using it in production.        
The extension is published under GNU LGPL v3 open source license

# Table of content
- [Introduction](#introduction)
- [In what situation should you install this extension?](#situation)
- [CAST AIP versions compatibility](#AIPcompatibility)
- [Supported DBMS servers](#SupportedDBMS)
- [Configuration instructions](#Configuration)
- [Operation instructions](#Operation)
   - [Source preparation and analysis configuration instructions](#preparation)
   - [Analysis processing](#Analysis)
   - [Checks to be performed upon analysis](#Checks)
- [What results can you expect?](#expect)
   - [List of quality rules](#rules)
- [Known issues](#KnownIssues)
- [Limitations and potential enhancements](#Limitations)
- [Release Notes](#RNs)

<a name="introduction"></a>
# Introduction 
This extension provides a blackbox file defining additional `sanitization methods` corresponding to parameter binding for several persistence frameworks (JDBC, JPA, Hibernate,...). This is an add-on to the standard configuration in order to enhance the accuracy of the results.     
For background on parameter binding, see the included documentation `WwSEs-SanitizationandCo-howtoprotectfrominjectionflawsandhowtodefinetheminAIP-230519-1237-2.pdf` in **documentation** folder, which is also part of the [Dataflow SME kit](https://extend.castsoftware.com/V2/packages/com.castsoftware.labs.dataflow.sme.kit) documentation.     
Note :  date suffix (initial was `230519-1237-2`) will vary, as the document get updated.    


See also **OWASP SQL injection prevention cheat sheet** : [Defense Option 1 = Prepared statements with parameterized queries](https://github.com/OWASP/CheatSheetSeries/blob/master/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md#defense-option-1-prepared-statements-with-parameterized-queries)
<a name="situation"></a>
# In what situation should you install this extension?
When your JEE application uses DBC, JPA or Hibernate parameter binding, and you want to enable User input check Data flow analyzer with accurate results for the rule **Avoid SQL injection vulnerabilities**.


How can one notice such a configuration is required ?
* In the Dashboard, at the end of the analysis      
When a violation for the rule **Avoid SQL injection vulnerabilities** shows a flow stack comprising parameter binding statements for all tainted input.    
These methods are usually named `setString, setInt, setLong, setDate, setParameter, ...` and are called just before the SQL statement execution.     

* In the SecurityAnalyzer log     
For instance, the log could reveal parameter binding methods used by the application, but not defined.     
The section to look for is starting with the message:    

2019-05-16 12:15:20,442 INFO  SecurityAnalyzer.BlackboxDynamic BlackboxInputsAndTargets **Method without neither implementation nor definition:**

Sample log records for a series of setXXX() methods not defined in default configuration (and defined in this extension) :
    
[classpath]java.sql.PreparedStatement.**setInt**([rt.jar]int,[rt.jar]int)
[classpath]java.sql.PreparedStatement.**setBlob**([rt.jar]int,ref [classpath]java.sql.Blob)
[classpath]java.sql.PreparedStatement.**setString**([rt.jar]int,ref [ee.minimum-1.2.1]java.lang.String)
[classpath]java.sql.PreparedStatement.**setArray**([rt.jar]int,ref [classpath]java.sql.Array)
[classpath]java.sql.PreparedStatement.**setNull**([rt.jar]int,[rt.jar]int)
[classpath]java.sql.PreparedStatement.**setDate**([rt.jar]int,ref [classpath]java.sql.Date)
[classpath]java.sql.PreparedStatement.**setObject**([rt.jar]int,ref [ee.minimum-1.2.1]java.lang.Object,[rt.jar]int)    
[classpath]java.sql.PreparedStatement.**setDouble**([rt.jar]int,[rt.jar]double)
[classpath]java.sql.PreparedStatement.**setLong**([rt.jar]int,[rt.jar]long)

Note:    
setXXX() methods for a class that is not part of a persistence framework, are not eligible.    
Only vetted persistence libraries are candidates to be defined as valid sanitization because the author ensure it performs the required neutralization for the given parameters.    

**List of supported libraries and classes** (partial support) for the last release :    

| Library name             | class package name                        | promoted in AIP since V. |
| -------------------------|:----------------------------------------- |:----------------------- |
| JDBC                     | java.sql.PreparedStatement                | 8.3.15 |
| JDBC                     | java.sql.CallableStatement                | 8.3.15 |
| Hibernate 3+             | org.hibernate.Query                       | 8.3.15 |  
| Hibernate 3+             | org.hibernate.SQLQuery                    | 8.3.15 |   
| Hibernate 3+             | org.hibernate.AbstractQueryImpl           | not yet |   
| Hibernate 3+             | org.hibernate.CollectionFilterImpl        | not yet |   
| Hibernate 3+             | org.hibernate.QueryImpl                   | not yet |    
| Hibernate 3+             | org.hibernate.SQLQueryImpl                | not yet |  
| JPA                      | javax.persistence.TypedQuery              | 8.3.15 |  
| JPA                      | javax.persistence.Query                   | 8.3.15 |  
| Spring JDBC              | org.springframework.jdbc.core.JdbcTemplate (partial) | not yet |  

**Upside** (not yet implemented in this extension)

| Library name             | class package name                        | status                  |
| -------------------------|:----------------------------------------- |:----------------------- |
| Oracle Database JDBC driver | interface oracle.jdbc.OraclePreparedStatement (62 methods setXXX)   | 8.3.42 |
| Oracle Database JDBC driver | interface oracle.jdbc.OracleCallableStatement (62 methods setXXX)   | 8.3.42 |
| Hibernate 1.x and 2.x    | net.sf.hibernate.Query                    | not yet |     
| Spring JDBC              | org.springframework.jdbc.core.namedparam class NamedParameterJdbcTemplate  | not yet |  
| Spring JDBC              | org.springframework.jdbc.core.PreparedStatementSetter                      | not yet |  
| Spring JPA               | org.springframework.jpa   class TBD                                        | not yet |  
| Spring Data JPA          | org.springframework.data.repository.query.Param            | not yet |  
| mySQL                    | com.mysql.cj.xdevapi.Statement                             | not yet |
| MyBatis                  | XML - using tag `bind name="pattern"` and  #pattern        | not yet |
| .NET provider for ODBC           | System.Data.Odbc.OdbcCommand                       | not yet |
| .NET provider for basic provider | System.Data.Common.DbCommand                       | not yet |
| .NET provider for Oracle provider| System.Data.OracleClient.SqlCommand (Obsolete API) | not yet |
| .NET provider for SQL Server     | System.Data.SqlClient.SqlCommand                   | not yet |
| .NET provider for OLE DB         | System.Data.OleDb.OleDbCommand                     | not yet |
| IBM Db2 JDBC driver | com.ibm.db2.jcc.DB2PreparedStatement (X methods setJccXXX)   | not yet |
| IBM Db2 JDBC driver | com.ibm.db2.jcc.DB2CallableStatement (X methods setJccXXX)   | not yet |
| SQLite JDBC driver | org.sqlite.jdbc4.JDBC3PreparedStatement / JDBC4PreparedStatement (X methods setXXX)   | not yet |

and more to come as soon as reported by observation in the field and systematic researches


<a name="AIPcompatibility"></a>
# CAST AIP versions compatibility

This extension is compatible with **all AIP versions from 8.3.3** and above, and will be also in future versions.

<a name="SupportedDBMS"></a>
# Supported DBMS servers

This extension is compatible with the following DBMS servers (hosting the Analysis Service):

| CAST AIP release       | CSS3  | CSS4 | PG on Linux |
| -----------------------|:----:|:------:|:--------: |
| All supported releases |   ![Supported](https://github.com/CAST-Extend/resourceALT/blob/master/check.png)  |    ![Supported](https://github.com/CAST-Extend/resourceALT/blob/master/check.png)   |    ![Supported](https://github.com/CAST-Extend/resourceALT/blob/master/check.png)    | 


<a name="Configuration"></a>
# Configuration instructions

Once registered, this extension is integrated to the normal process of CAST analysis.

<a name="Operation"></a>
# Operation instructions

<a name="preparation"></a>
## Source preparation and analysis configuration instructions
Follow the process described in [Dataflow SME kit](https://extend.castsoftware.com/V2/packages/com.castsoftware.labs.dataflow.sme.kit)

<a name="Analysis"></a>
## Analysis processing

Analysis will be conducted as follow:       
Follow the process described in [Dataflow SME kit](https://extend.castsoftware.com/V2/packages/com.castsoftware.labs.dataflow.sme.kit)

<a name="Checks"></a>
## Checks to be performed upon analysis

As for any analysis, the following checks must be performed in order to ensure correct results:       
* Check the logs described below:     
**SecurityAnalyzer.log**     
1) Check that the custom blackbox named **`sql.sanitization_addon_2.1.0`** (version will vary) has been loaded correctly as follow:              

2019-05-23 02:29:49,611 INFO  CastIL.Application AddBlackbox **Adding blackbox** C:\ProgramData\CAST\CAST\Extensions\com.castsoftware.labs.dataflow.for.sql.sanitization.2.1.0\configuration\blackboxes\sql.sanitization.blackbox.xml    
2019-05-23 02:29:49,613 INFO  CastIL.Blackboxes.BlackBoxHelper Validate **Validating sql.sanitization_addon_2.1.0**

No other message is displayed when DataflowRunner loads such blackbox file defining sanitization methods.     


<a name="expect"></a>
# What results can you expect?

For JEE applications using JDBC, JPA or Hibernate parameter binding, SQL injection' false positives will be removed, giving more accurate results.

<a name="rules"></a>
## List of quality rules

none


<a name="KnownIssues"></a>
# Known issues

- none

<a name="Limitations"></a>
# Limitations and potential enhancements

- methods using generics parameter are not yet defined.    

<a name="RNs"></a>
## Release Notes

## Version 2.1.0 Release Notes
* Initial publication
* Defines as sanitization **90 methods** of **5 classes** for 3 persistence frameworks (JDBC, JPA, Hibernate)

## Version 2.1.1 Release Notes
* PDF documentation added to the extension

## Version 2.2.0 Release Notes
* Added 5 classes for Hibernate 3+ : org.hibernate.SQLQuery, org.hibernate.AbstractQueryImpl, org.hibernate.CollectionFilterImpl, org.hibernate.QueryImpl, org.hibernate.SQLQueryImpl 

## Version 2.3.0 Release Notes
* Made the sanitization definition restricted to SQL injection flaw searches (the 3 QRs are covered: native, persisted and through API)    
* PDF documentation updated (located in \com.castsoftware.labs.dataflow.for.sql.sanitization\documentation)
* PPT training module added (located in \com.castsoftware.labs.dataflow.for.sql.sanitization\documentation)

## Version 2.4.0 Release Notes
* Added 1 signature for new class System.Data.SqlClient.SqlParameterCollection (.NET Data Provider for SQL Server)   
* Splitted the existing definitions in 2 chunks, one is not loaded by default, because it is already promoted in AIP since 8.3.15.  

Upside (future version):
* Added X classes for Spring JDBC Template : xxxxxxxxxxx  
