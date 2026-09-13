/*
 *
 * Copyright (C) 2019-2025, Broadband Forum
 * Copyright (C) 2024-2025, Vantiva Technologies SAS
 * Copyright (C) 2016-2024  CommScope, Inc
 * Copyright (C) 2020, BT PLC
 * Copyright (C) 2022, Snom Technology GmbH
 * Copyright (C) 2025 Inango
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

/**
 * \file vendor_defs.h
 *
 * Header file containing defines controlling the build of USP Agent,
 * which may be modified by the vendor
 *
 */
#ifndef VENDOR_DEFS_H
#define VENDOR_DEFS_H

//------------------------------------------------------------------------------
// Definitions used to size static arrays
// You are unlikely to need to change these
#define MAX_DM_INSTANCE_ORDER 6   // Maximum number of instance numbers in a data model schema path (ie number of '{i}' in the schema path)
#define MAX_DM_PATH (256)           // Maximum number of characters in a data model path
#define MAX_DM_VALUE_LEN (4096)     // Maximum number of characters in a data model parameter value
#define MAX_DM_SHORT_VALUE_LEN (MAX_DM_PATH) // Maximum number of characters in an (expected to be) short data model parameter value
#define MAX_ENDPOINT_ID_LEN (256)   // Maximum number of characters in an Endpoint ID
#define MAX_MSG_ID_LEN (256)        // Maximum number of characters in a USP message ID allocated by this Agent
#define MAX_PATH_SEGMENTS (32)      // Maximum number of segments (eg "Device, "LocalAgent") in a path. Does not include instance numbers.
#define MAX_COMPOUND_KEY_PARAMS 4   // Maximum number of parameters in a compound unique key
#define MAX_SEARCH_KEYS 10          // Maximum number of parameters in a search expression

#define MAX_CONTROLLERS 10           // Maximum number of controllers which may be present in the DB (Device.LocalAgent.Controller.{i})
#define MAX_CONTROLLER_MTPS 3       // Maximum number of MTPs that a controller may have in the DB (Device.LocalAgent.Controller.{i}.MTP.{i})
#define MAX_AGENT_MTPS (MAX_CONTROLLERS)  // Maximum number of MTPs that an agent may have in the DB (Device.LocalAgent.MTP.{i})
#define MAX_STOMP_CONNECTIONS (MAX_CONTROLLERS)  // Maximum number of STOMP connections that an agent may have in the DB (Device.STOMP.Connection.{i})
#define MAX_USP_SERVICES 10          // Maximum number of USP services which can connect, when acting as a broker
#define MAX_UDS_SERVERS 4           // Maximum number of UDS sockets that an agent may have in the DB (Device.UnixDomainSockets.UnixDomainSocket.{i})

#define MAX_COAP_CONNECTIONS (MAX_CONTROLLERS)  // Maximum number of CoAP connections that an agent may have in the DB (Device.LocalAgent.Controller.{i}.MTP.{i}.CoAP)
#define MAX_COAP_SERVERS 5          // Maximum number of interfaces which an agent listens for CoAP messages on
#define MAX_COAP_CLIENTS (MAX_CONTROLLERS)  // Maximum number of CoAP controllers which an agent sends to
#define MAX_COAP_SERVER_SESSIONS 2      // Maxiumum number of simultaneous sessions with CoAP controllers which the agent can service
#define MAX_MQTT_SUBSCRIPTIONS 5
#define MAX_WEBSOCKET_CLIENTS (MAX_CONTROLLERS)  // Maximum number of WebSocket controllers which an agent sends to, or receives from
#define MAX_NODE_MAP_BUCKETS  1024  // Maximum number of buckets in the data model node map. This should be set to at least the number of registered parameters and objects in the data model
#define USP_LOG_MAXLEN  (10*1024)   // Maximum number of characters in a single log statement
#define MAX_FD_VECTOR_ENTRIES (MAX_USP_SERVICES * MAX_UDS_SERVERS)  // Maximum number of file descriptor buffers that can be in global map
#define MAX_UDS_FDS 8               // Maximum number of file descriptors supported in the ancilliary data of a UDS MTP record

// Uncomment and change the following define to override the severity level of messages sent to syslog.
// Refer to the syslog documentation and its priority argument to know the possible values.
//#define SYSLOG_SEVERITY_OVERRIDE LOG_ERR

// Maximum number of MQTT Client Connections (Device.MQTT.Client.{i})
// NOTE: If you change this, you must also change the SSL callback functions within mqtt.c (mqtt_verify_callbacks)
// NOTE: This also needs to match the number of controllers connected to MQTT, even if all controllers are using the same MQTT client
// connection. This is because it is too complex for the code to take this into account in ValidateMtpResourceAvailable()
#define MAX_MQTT_CLIENTS (10)

// Maximum number of bytes allowed in a USP protobuf message.
// This is not used to size any arrays, just used as a security measure to prevent rogue controllers crashing
// the agent process with out of memory
#define MAX_USP_MSG_LEN (5*1024*1024)

// Maximum number of bytes allowed in a UDS MTP frame payload
// This limits the UDS payload length as a security measure to prevent rogue controllers crashing the agent process by consuming too much memory
// UDS could be receiving a large response to a USP message so the default is quite large
#define MAX_UDS_FRAME_PAYLOAD_LEN (MAX_USP_MSG_LEN)

// Period of time (in seconds) between polling values that have value change notification enabled on them
#define VALUE_CHANGE_POLL_PERIOD  (15)

// Location of the database file to use, if none is specified on the command line when invoking this executable
// NOTE: As the database needs to be stored persistently, this should be changed to a directory which is not cleared on boot up
#define DEFAULT_DATABASE_FILE               OBUSPA_LOCAL_STATE_DIR "/usp.db"

// Location of unix domain stream file used for CLI communication between client and server
#define CLI_UNIX_DOMAIN_FILE                "/tmp/usp_cli"

// Location of file or directory containing certificates to report in Device.Security.Certificate
// NOTE: These certificates are not added to the agent's trust store
#define SYSTEM_CERT_PATH                     ""      /* "/etc/ssl/certs" */

// Location of OB-UDP-ST (speed test) executable
#define UDPST_PATH "/opt/udpst"

//-----------------------------------------------------------------------------------------
// Definitions associated with grouped parameter get/set
// Each group represents a software component that can set/get a list of data model parameters in a single operation via RPC/messaging
#define MAX_VENDOR_PARAM_GROUPS  MAX_USP_SERVICES+10 // Maximum number of software components that implement the data model
#define GROUP_GET_CHUNK_SIZE     500                 // Specifies the maximum number of parameters to get at one time from a data model provider component

// Uncomment the following define to perform each parameter set individually, rather than in a group
// This must be uncommented if the underlying data model implementation does not support commit/abort transactional semantics
//#define SET_GROUPED_PARAMETERS_INDIVIDUALLY

// Uncomment the following define to perform each parameter get individually, rather than in a group
// Typically, this would only be used during development testing/debugging
//#define GET_GROUPED_PARAMETERS_INDIVIDUALLY

//-----------------------------------------------------------------------------------------
// Defines associated with factory reset database
// Location of the file containing a factory reset database (SQLite database file)
// NOTE: This may be NULL or an empty string, if the factory reset database is created by an external script, rather than being a simple fixed file.
#define FACTORY_RESET_FILE      ""

// Uncomment the following to get the values of the factory reset parameters from VENDOR_GetFactoryResetParams()
// #define INCLUDE_PROGRAMMATIC_FACTORY_RESET

//-----------------------------------------------------------------------------------------
// Uncomment the following to remove code and features from the standard build
//#define REMOVE_DEVICE_INFO               // Removes DeviceInfo from the core data model. It must instead be provided by the vendor.
//#define REMOVE_DEVICE_TIME               // Removes Device.Time from the core data model. It must instead be provided by the vendor.
//#define REMOVE_USP_BROKER                // Removes all USP Broker functionality, including Device.USPServices
//#define REMOVE_USP_SERVICE               // Removes all USP Service functionality
//#define REMOVE_DEVICE_REBOOT             // Removes Device.Reboot() from the core data model
//#define REMOVE_DEVICE_FACTORY_RESET      // Removes Device.FactoryReset() from the core data model
//#define REMOVE_DEVICE_SCHEDULE_TIMER     // Removes Device.ScheduleTimer() from the core data model
//#define REMOVE_DEVICE_BOOT_EVENT         // Removes Device.Boot! from the core data model
//#define REMOVE_DEVICE_SECURITY           // Removes all certificate and TLS related code. Removes DM elements Device.Security, Device.LocalAgent.Certificate and ControllerTrust Challenge/Response mechanism
//#define REMOVE_DEVICE_SECURITY_CERTIFICATE    // Removes Device.Security.Certificate and Device.Security from the core data model
//#define REMOVE_SELF_TEST_DIAG_EXAMPLE    // Removes Self Test diagnostics example code
//#define REMOVE_DEVICE_PERIODIC_STATS     // Removes Device.PeriodicStatistics from the core data model
#define REMOVE_IP_CAPACITY_DIAG          // Removes Device.IP.Diagnostics.IPLayerCapacity() from the core data model

//#define DONT_SORT_GET_INSTANCES          // Disables the sorting of data model paths returned in a GetInstancesResponse. Useful for slow devices supporting large data models.

// Uncomment the following defines to add code and features to the standard build
//#define VALIDATE_OUTPUT_ARG_NAMES        // Checks that the output argument names in operations and events formed by code in USP Agent
                                           // match the schema registered in the data model by USP_REGISTER_OperationArguments() and USP_REGISTER_EventArguments

//-----------------------------------------------------------------------------------------
// The following define controls whether STOMP connects over the default WAN interface, or
// whether the Linux routing tables can decide which interface to use
// Comment out the following define if you want to let the Linux routing tables decide which network interface to use for USP connections
// Letting the Linux routing tables decide is better for devices that can connect to the STOMP server through either
// WiFi or ethernet, and either of these interfaces could be down at any one time
#define CONNECT_ONLY_OVER_WAN_INTERFACE

//-----------------------------------------------------------------------------------------
// OUI (Organization Unique Identifier) to use for this CPE. This code will be unique to the manufacturer
// This may be overridden by an environment variable. See GetDefaultOUI(). Or by a vendor hook for Device.DeviceInfo.ManufacturerOUI (if REMOVE_DEVICE_INFO is defined)
#define VENDOR_OUI "012345"

// Various defines for constant parameters in Device.DeviceInfo
// These defines are only used if USP Agent core implements DeviceInfo (see REMOVE_DEVICE_INFO above)
// These values may be overridden by entries in the database
#define VENDOR_PRODUCT_CLASS "USP Agent"   // Configures the default value of Device.DeviceInfo.ProductClass
#define VENDOR_MANUFACTURER  "Manufacturer"   // Configures the default value of Device.DeviceInfo.Manufacturer
#define VENDOR_MODEL_NAME    "USP Agent"   // Configures the default value of Device.DeviceInfo.ModelName

// URI of data model implemented by USP Agent
#define BBF_DATA_MODEL_URI "urn:broadband-forum-org:tr-181-2-12-0"

// Name of interface on which the WAN is connected.
// This interface is used to get the serial number of the agent (as MAC address) for the endpoint_id string
// It is also the interface used for all USP communications
// This may be overridden using the '-i' option or by an environment variable. See nu_macaddr_wan_ifname().
#define DEFAULT_WAN_IFNAME "eth0"

// Key used to obfuscate (using XOR) all secure data model parameters stored in the USP Agent database (eg passwords)
#define PASSWORD_OBFUSCATION_KEY  "$%^&*()@~#/,?"

// Timeout (in seconds) when performing a connect to a STOMP or MQTT broker
#define STOMP_CONNECT_TIMEOUT 10
#define MQTT_CONNECT_TIMEOUT 10

// Number of seconds after a STOMP server heartbeat was expected, before retrying the connection
#define STOMP_SERVER_HEARTBEAT_GRACE_PERIOD 10

// Delay before starting USP Agent as a daemon. Used as a workaround in cases where other services (eg DNS) are not ready at the time USP Agent is started
#define DAEMON_START_DELAY_MS   0

// Comma separated list of network interface names on which CoAP should listen for USP messages
// An empty list or "any" indicates to listen on all interfaces
// This may be overridden using the '-i' option (only one interface name is supported, if using '-i')
#define COAP_LISTEN_INTERFACES    "eth0"  /* "lo, enp0s9" */

// Network interface name that USP Agent's websocket server listens on (only one interface is currently supported)
// An empty list or "any" indicates to listen on all interfaces
// This may be overridden using the '-i' option
#define WEBSOCKET_LISTEN_INTERFACE "eth0"  /*"lo"*/

// Fallback QoS value for MQTT messages when not configured by TR-369 parameters.
#define MQTT_FALLBACK_QOS 0 /* 0, 1, 2 */

//-----------------------------------------------------------------------------------------
// Defines for Bulk Data Collection
// NOTE: Some of these integer values are converted to string literals by C-preprocessor for registering parameter defaults
//       So these values must be simple ints, and must not contain brackets etc
//       If after modifying, you are unsure, try reading back the default values from an empty database and checking that they make sense
#define BULKDATA_MAX_PROFILES 5                    // Maximum number of bulk data profiles supported
#define BULKDATA_MAX_RETAINED_FAILED_REPORTS 3     // Maximum number of retained failed bulk data reports
#define BULKDATA_MINIMUM_REPORTING_INTERVAL 1    // Minimum supported reporting interval, in seconds
#define BULKDATA_HTTP_AUTH_METHOD  CURLAUTH_BASIC  // HTTP Authentication method to use. Note: Normally over https

#define BULKDATA_CONNECT_TIMEOUT 30   // Timeout (in seconds) when attempting to connect to a bulk data collection server
#define BULKDATA_TOTAL_TIMEOUT   60   // Total timeout (in seconds) to connect and send to a bulk data collection server
                                      // BULKDATA_TOTAL_TIMEOUT includes BULKDATA_CONNECT_TIMEOUT, so should be larger than it.

//-----------------------------------------------------------------------------------------
// Defines for Periodic Statistics (Device.PeriodicStatistics)
// NOTE: Some of these integer values are converted to string literals by C-preprocessor for registering parameter defaults
//       So these values must be simple ints, and must not contain brackets etc
#define PERIODIC_STATS_MAX_SAMPLE_SETS 5             // Maximum number of sample sets supported
#define PERIODIC_STATS_MIN_SAMPLE_INTERVAL 1         // Minimum supported sample interval, in seconds (Device.PeriodicStatistics.MinSampleInterval)
#define PERIODIC_STATS_MAX_REPORT_SAMPLES 100        // Maximum number of samples stored for each statistic (Device.PeriodicStatistics.MaxReportSamples)
                                                     // NOTE: All samples of a statistic must fit in a value of MAX_DM_VALUE_LEN characters when read
#define PERIODIC_STATS_INTERNAL_SAMPLE_INTERVAL 60   // Interval (in seconds) at which parameters are read within a sample interval, when a
                                                     // parameter's CalculationMode is Minimum, Maximum or Average

//-----------------------------------------------------------------------------------------
// Uncomment the following define to ensure that DM_LONG and DM_ULONG values are represented with full precision
// in JSON formatted data (e.g. Bulk Data Collection reports and USP Boot! event)
// If this if undefined, they are represented as floating point doubles, with some loss of precision
#define REPRESENT_JSON_NUMBERS_WITH_FULL_PRECISION

//-----------------------------------------------------------------------------------------
// Uncomment the following define if you want to use the old way of validating paths for subscriptions, Boot! parameters and Bulk Data parameters.
// The old way was to actually resolve the path, checking that the path exists in the supported data model
// The new way performs basic textual checks on the validity of the path but does not check that it exists in the supported data model
//#define USE_LEGACY_PATH_VALIDATION

//-----------------------------------------------------------------------------------------
// Uncomment the following define to include the End-to-End Session context in OB-USP-A
// The current E2E Session Context support is partial and lot of cases are not fully implemented yet.
//#define E2ESESSION_EXPERIMENTAL_USP_V_1_2

//-----------------------------------------------------------------------------------------
// Uncomment the following define to include file descriptor passing via the UDS MTP
// This is experimental as it doesn't match the USP Specification for the feature being discussed
//#define FD_PASSING_EXPERIMENTAL

//-----------------------------------------------------------------------------------------
// Instance numbers of roles in Device.LocalAgent.Controller.Role.{i}
#define ROLE_FULL_ACCESS    1   // Instance number of role providing full data model access for trusted controllers
#define ROLE_UNTRUSTED      2   // Instance number of role to use for untrusted controllers
#define ROLE_NON_SSL        ROLE_FULL_ACCESS  // Inherited role instance to use if SSL is not being used for the MTP
#define ROLE_DEFAULT        ROLE_FULL_ACCESS  // Inherited role instance to use if the controller cert does not have an associated inherited role
#define ROLE_UDS            ROLE_FULL_ACCESS  // Inherited role instance to use for USP requests received over UDS unauthenticated connection
#define ROLE_UDS_AUTH       ROLE_UNTRUSTED    // Inherited role instance to use for USP requests received over UDS authenticated connection
#define ROLE_TRUST_STORE_DEFAULT ROLE_FULL_ACCESS  // Inherited role instance to use for trust store certificates specified with the -t option

#define MAX_CTRUST_ROLES    8  // Maximum number of roles that can be present in Device.LocalAgent.ControllerTrust.Role.{i}

//-----------------------------------------------------------------------------------------
// Comma separated list of parameters which are supported in search expression based permissions
// Each parameter must be a unique key in the table referenced by the permission (as the search expression must resolve to a single instance)
#define ALLOWED_PARAMS_FOR_SE_BASED_PERMS "Alias, Name"

//-----------------------------------------------------------------------------------------
// Tests for incompatible build defines
#ifdef REMOVE_DEVICE_SECURITY
#if !defined(DISABLE_STOMP) || defined(ENABLE_COAP) || defined(ENABLE_MQTT) || defined(ENABLE_WEBSOCKETS) || !defined(REMOVE_DEVICE_BULKDATA)
#error "If REMOVE_DEVICE_SECURITY is defined, then STOMP, CoAP, MQTT, WebSockets and Bulk Data Collection must be disabled"
#endif
#endif

#ifndef ENABLE_UDS
#if !defined(REMOVE_USP_BROKER) || !defined(REMOVE_USP_SERVICE)
#error "If UDS MTP is disabled, then REMOVE_USP_BROKER and REMOVE_USP_SERVICE must be defined"
#endif
#endif

#ifdef FD_PASSING_EXPERIMENTAL
#if !defined(ENABLE_UDS)
#error "If FD_PASSING_EXPERIMENTAL is enabled, then the UDS MTP must also be enabled"
#endif
#endif

//-----------------------------------------------------------------------------------------
// Comment out the following line to remove the AddCertificate() and Delete() certificate support
#define ADD_CERT_SUPPORT

// Location of directory used to store trust store certificates which are capable of being added/deleted by a USP Controller
// NOTE: As the certs need to be stored persistently, this should be changed to a directory which is not cleared on boot up
#define MUTABLE_CERT_DIR   OBUSPA_LOCAL_STATE_DIR "/mutable_certs"

// Range of instance numbers used for certificates which are capable of being added/deleted by a USP Controller
// The instance number is the same in both tables (Device.LocalAgent.Certificate and Device.Security.Certificate)
// and starts from the value below. This number must be larger than the number of certificates added by all other methods
#define MUTABLE_CERT_FIRST_INSTANCE (1000)

#endif // VENDOR_DEFS_H
