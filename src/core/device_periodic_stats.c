/*
 *
 * Copyright (C) 2026, Broadband Forum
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
 * \file device_periodic_stats.c
 *
 * Implements the Device.PeriodicStatistics data model object (TR-181 v2.19, USP variant)
 *
 * Each enabled sample set runs a sync timer. The timer fires at the end of every sample interval
 * (aligned to TimeReference) and, if any parameter in the sample set uses a CalculationMode of
 * Minimum, Maximum or Average, also every PERIODIC_STATS_INTERNAL_SAMPLE_INTERVAL seconds within
 * the sample interval (the 'internal sample interval' referred to by TR-181).
 *
 * At each timer tick, all enabled parameters in the sample set are read, and the value read is
 * accumulated into the statistic for the sample interval in progress. At the end of the sample
 * interval the statistic is stored in the sample set's list of samples, and a Push! event is sent
 * if the number of sample intervals completed is a multiple of FetchSamples.
 *
 * Numeric values are accumulated as doubles, so integer values larger than 2^53 lose precision.
 * The Histogram CalculationMode is not supported.
 *
 */

#include "vendor_defs.h"

#ifndef REMOVE_DEVICE_PERIODIC_STATS
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <math.h>

#include "common_defs.h"
#include "data_model.h"
#include "usp_api.h"
#include "msg_handler.h"
#include "dm_access.h"
#include "dm_exec.h"
#include "sync_timer.h"
#include "iso8601.h"
#include "text_utils.h"
#include "group_get_vector.h"
#include "device.h"

//------------------------------------------------------------------------------
// String versions of defines in vendor_defs.h
#define PERIODIC_STATS_MIN_SAMPLE_INTERVAL_STR  TO_STR(PERIODIC_STATS_MIN_SAMPLE_INTERVAL)
#define PERIODIC_STATS_MAX_REPORT_SAMPLES_STR   TO_STR(PERIODIC_STATS_MAX_REPORT_SAMPLES)

//------------------------------------------------------------------------------
// Data model paths implemented by this component
#define PERIODIC_STATS_ROOT       "Device.PeriodicStatistics"
#define SAMPLE_SET_ROOT           PERIODIC_STATS_ROOT ".SampleSet"
#define SAMPLE_SET_PUSH_EVENT     SAMPLE_SET_ROOT ".{i}.Push!"

//------------------------------------------------------------------------------
// Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.SampleMode
typedef enum
{
    kSampleMode_Current,
    kSampleMode_Change,
    kSampleMode_Max
} sample_mode_t;

const enum_entry_t sample_modes[kSampleMode_Max] =
{
    { kSampleMode_Current,  "Current" },
    { kSampleMode_Change,   "Change" },
};

//------------------------------------------------------------------------------
// Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.CalculationMode
typedef enum
{
    kCalcMode_Latest,
    kCalcMode_Minimum,
    kCalcMode_Maximum,
    kCalcMode_Average,
    kCalcMode_Max
} calc_mode_t;

const enum_entry_t calc_modes[kCalcMode_Max] =
{
    { kCalcMode_Latest,     "Latest" },
    { kCalcMode_Minimum,    "Minimum" },
    { kCalcMode_Maximum,    "Maximum" },
    { kCalcMode_Average,    "Average" },
};

//------------------------------------------------------------------------------
// State of a parameter's value with respect to its Low/HighThreshold (used to calculate Failures)
typedef enum
{
    kThresholdState_Unknown,        // No sample value has been calculated since the parameter was enabled
    kThresholdState_InRange,
    kThresholdState_Low,
    kThresholdState_High
} threshold_state_t;

//------------------------------------------------------------------------------
// Statistic stored for a parameter at the end of a sample interval
typedef struct
{
    char *value;                // Statistic (formatted as a string), or NULL if no data was collected during the sample interval
    unsigned sample_seconds;
    bool is_suspect;
} ps_stat_t;

//------------------------------------------------------------------------------
// Parameter monitored by a sample set (Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i})
typedef struct
{
    int instance;               // Instance number in Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}
    bool is_enabled;
    char reference[MAX_DM_PATH];
    sample_mode_t sample_mode;
    calc_mode_t calc_mode;
    int low_threshold;
    int high_threshold;
    unsigned failures;
    threshold_state_t threshold_state;

    // State accumulated during the sample interval in progress
    bool is_numeric;            // Set if the referenced parameter has a numeric type. Only valid if last_read_ok
    bool last_read_ok;          // Set if the last read of the parameter was successful
    double last_raw;            // Value of the parameter (before SampleMode is applied) at the last successful read (numeric parameters only)
    char *last_str;             // Value of the parameter at the last successful read (non numeric parameters only)
    bool have_start_value;      // Set if start_value is valid
    double start_value;         // Value of the parameter at the start of the internal sample interval (Change sample mode only)
    bool have_stat;             // Set if at least one sampled value has been accumulated
    double latest;              // Sampled values accumulated so far
    double minimum;
    double maximum;
    double sum;
    int count;
    bool read_failed;           // Set if any read of the parameter failed during the sample interval
    bool is_suspect;
    unsigned seconds_collected; // Number of seconds during the sample interval for which the parameter was successfully read
    time_t last_sample_time;    // Per-parameter accounting, including parameters enabled part way through an interval

    // Stored statistics (oldest first). Always contains the same number of entries as the sample set's samples[]
    ps_stat_t *stats;
} ps_param_t;

//------------------------------------------------------------------------------
// Sample interval stored by a sample set
typedef struct
{
    time_t start_time;
    time_t end_time;
} ps_sample_t;

//------------------------------------------------------------------------------
// Sample set (Device.PeriodicStatistics.SampleSet.{i})
typedef struct
{
    int instance;               // Instance number in Device.PeriodicStatistics.SampleSet.{i}. INVALID denotes that the slot is not used
    bool is_enabled;

    // Cached versions of parameters from the data model
    unsigned sample_interval;
    unsigned report_samples;
    time_t time_reference;
    unsigned fetch_samples;

    // The following variables are only used whilst the sample set is enabled
    time_t effective_time_reference;  // TimeReference, or the time collection was enabled if TimeReference is the Unknown Time
    time_t interval_start_time;       // Time at which the sample interval in progress started
    time_t interval_end_time;         // Time at which the sample interval in progress is scheduled to complete
    time_t last_tick_time;            // Time at which the parameters were last read
    bool is_forced;                   // Set if ForceSample() was called during the sample interval in progress (the last stored sample is a partial sample)

    // Stored samples (oldest first)
    ps_sample_t *samples;
    int num_samples;

    // Parameters monitored by this sample set
    ps_param_t *params;
    int num_params;
} ps_sample_set_t;

//------------------------------------------------------------------------------
// Array of all sample sets
static ps_sample_set_t sample_sets[PERIODIC_STATS_MAX_SAMPLE_SETS];
static char *sample_set_unique_keys[] = { "Name" };
static char *ps_param_unique_keys[] = { "Reference" };

//------------------------------------------------------------------------------
// Array of arguments sent in Push! event
static char *push_event_args[] =
{
    "Parameter.{i}.Reference",
    "Parameter.{i}.Values",
    "Parameter.{i}.SampleSeconds",
    "Parameter.{i}.SuspectData",
    "Parameter.{i}.Failures",
};

//------------------------------------------------------------------------------
// Forward declarations. Note these are not static, because we need them in the symbol table for USP_LOG_Callstack() to show them
int Validate_AddSampleSet(dm_req_t *req);
int Validate_SampleSetName(dm_req_t *req, char *value);
int ValidatePsUniqueKey(char *table, int instance, char *name, char *value);
int Validate_SampleInterval(dm_req_t *req, char *value);
int Validate_ReportSamples(dm_req_t *req, char *value);
int Validate_FetchSamples(dm_req_t *req, char *value);
int Validate_PsParamReference(dm_req_t *req, char *value);
int Validate_PsParamSampleMode(dm_req_t *req, char *value);
int Validate_PsParamCalculationMode(dm_req_t *req, char *value);
int NotifyChange_SampleSetEnable(dm_req_t *req, char *value);
int NotifyChange_SampleInterval(dm_req_t *req, char *value);
int NotifyChange_ReportSamples(dm_req_t *req, char *value);
int NotifyChange_SampleSetTimeReference(dm_req_t *req, char *value);
int NotifyChange_FetchSamples(dm_req_t *req, char *value);
int NotifyChange_PsParamEnable(dm_req_t *req, char *value);
int NotifyChange_PsParamReference(dm_req_t *req, char *value);
int NotifyChange_PsParamSampleMode(dm_req_t *req, char *value);
int NotifyChange_PsParamCalculationMode(dm_req_t *req, char *value);
int NotifyChange_PsParamLowThreshold(dm_req_t *req, char *value);
int NotifyChange_PsParamHighThreshold(dm_req_t *req, char *value);
int Notify_SampleSetAdded(dm_req_t *req);
int Notify_SampleSetDeleted(dm_req_t *req);
int Notify_PsParamAdded(dm_req_t *req);
int Notify_PsParamDeleted(dm_req_t *req);
int Get_ReportStartTime(dm_req_t *req, char *buf, int len);
int Get_ReportEndTime(dm_req_t *req, char *buf, int len);
int Get_SampleSetSampleSeconds(dm_req_t *req, char *buf, int len);
int Get_PsParamSampleSeconds(dm_req_t *req, char *buf, int len);
int Get_PsParamSuspectData(dm_req_t *req, char *buf, int len);
int Get_PsParamValues(dm_req_t *req, char *buf, int len);
int Get_PsParamFailures(dm_req_t *req, char *buf, int len);
int GetAuto_SampleSetController(dm_req_t *req, char *buf, int len);
int ForceSample(dm_req_t *req, char *command_key, kv_vector_t *input_args, kv_vector_t *output_args);
int ForceCollection(dm_req_t *req, char *command_key, kv_vector_t *input_args, kv_vector_t *output_args);
int ProcessSampleSetAdded(int instance);
void ProcessSampleSetDeleted(ps_sample_set_t *ss);
int ProcessPsParamAdded(ps_sample_set_t *ss, int instance);
void ProcessPsParamDeleted(ps_sample_set_t *ss, ps_param_t *pp);
int ReadPsParamConfig(ps_sample_set_t *ss, ps_param_t *pp);
int StartSampleSet(ps_sample_set_t *ss);
void StopSampleSet(ps_sample_set_t *ss);
int RestartSampleSet(ps_sample_set_t *ss);
void ProcessSampleSet(int id);
void SampleAllParams(ps_sample_set_t *ss, time_t tick_time);
void PreviewSample(ps_sample_set_t *ss, time_t now);
void AccumulateSample(ps_param_t *pp, char *value, unsigned seconds);
void UpdateThresholdState(ps_param_t *pp, double sampled);
threshold_state_t CalcThresholdState(ps_param_t *pp, double sampled);
void CompleteInterval(ps_sample_set_t *ss);
void StoreSample(ps_sample_set_t *ss, time_t end_time, bool is_partial);
void CalcStat(ps_param_t *pp, ps_stat_t *stat);
void ResetPsParamInterval(ps_param_t *pp);
void ResetPsParamCollection(ps_param_t *pp);
void ClearPsParamStats(ps_param_t *pp, int old_num_stats, int new_num_stats);
void DropOldestSamples(ps_sample_set_t *ss, int num_to_drop);
void DiscardSamples(ps_sample_set_t *ss);
int SendPushEvent(ps_sample_set_t *ss);
int CalcSampleSetCombinedRole(ps_sample_set_t *ss, combined_role_t **role, combined_role_t *combined_role, int *cont_instance);
bool NeedsInternalSampling(ps_sample_set_t *ss);
int ScheduleNextTick(ps_sample_set_t *ss);
bool IsFetchBoundary(ps_sample_set_t *ss, time_t end_time);
unsigned CalcWaitTimeToNextInterval(time_t interval, time_t time_reference);
void FormatNumber(double value, char *buf, int len);
int AppendToList(char *buf, int len, int *pos, char *item, int index);
int FormPsParamValues(ps_sample_set_t *ss, ps_param_t *pp, char *buf, int len);
void FormPsParamSampleSeconds(ps_sample_set_t *ss, ps_param_t *pp, char *buf, int len);
void FormPsParamSuspectData(ps_sample_set_t *ss, ps_param_t *pp, char *buf, int len);
void FormSampleSetSampleSeconds(ps_sample_set_t *ss, char *buf, int len);
ps_sample_set_t *FindFreeSampleSet(void);
ps_sample_set_t *FindSampleSet(int instance);
ps_param_t *FindPsParam(ps_sample_set_t *ss, int instance);

/*********************************************************************//**
**
** DEVICE_PERIODIC_STATS_Init
**
** Initialises this component, and registers all parameters which it implements
**
** \param   None
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int DEVICE_PERIODIC_STATS_Init(void)
{
    int i;
    int err = USP_ERR_OK;
    ps_sample_set_t *ss;

    // Initialise all sample sets
    memset(sample_sets, 0, sizeof(sample_sets));
    for (i=0; i<PERIODIC_STATS_MAX_SAMPLE_SETS; i++)
    {
        ss = &sample_sets[i];
        ss->instance = INVALID;
    }

    // Register data model elements implemented by this component
    // Device.PeriodicStatistics.
    err |= USP_REGISTER_Param_Constant(PERIODIC_STATS_ROOT ".MinSampleInterval", PERIODIC_STATS_MIN_SAMPLE_INTERVAL_STR, DM_UINT);
    err |= USP_REGISTER_Param_Constant(PERIODIC_STATS_ROOT ".MaxReportSamples", PERIODIC_STATS_MAX_REPORT_SAMPLES_STR, DM_UINT);

    // Device.PeriodicStatistics.SampleSet.{i}
    err |= USP_REGISTER_Object(SAMPLE_SET_ROOT ".{i}", Validate_AddSampleSet, NULL, Notify_SampleSetAdded,
                                                       NULL, NULL, Notify_SampleSetDeleted);
    err |= USP_REGISTER_Param_NumEntries(PERIODIC_STATS_ROOT ".SampleSetNumberOfEntries", SAMPLE_SET_ROOT ".{i}");
    err |= USP_REGISTER_DBParam_Alias(SAMPLE_SET_ROOT ".{i}.Alias", NULL);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.Enable", "false", NULL, NotifyChange_SampleSetEnable, DM_BOOL);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.Name", "", Validate_SampleSetName, NULL, DM_STRING);
    err |= USP_REGISTER_DBParam_ReadOnlyAuto(SAMPLE_SET_ROOT ".{i}.Controller", GetAuto_SampleSetController, DM_STRING);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.SampleInterval", "3600", Validate_SampleInterval, NotifyChange_SampleInterval, DM_UINT);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.ReportSamples", "24", Validate_ReportSamples, NotifyChange_ReportSamples, DM_UINT);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.TimeReference", UNKNOWN_TIME_STR, NULL, NotifyChange_SampleSetTimeReference, DM_DATETIME);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.FetchSamples", "1", Validate_FetchSamples, NotifyChange_FetchSamples, DM_UINT);
    err |= USP_REGISTER_VendorParam_ReadOnly(SAMPLE_SET_ROOT ".{i}.ReportStartTime", Get_ReportStartTime, DM_DATETIME);
    err |= USP_REGISTER_VendorParam_ReadOnly(SAMPLE_SET_ROOT ".{i}.ReportEndTime", Get_ReportEndTime, DM_DATETIME);
    err |= USP_REGISTER_VendorParam_ReadOnly(SAMPLE_SET_ROOT ".{i}.SampleSeconds", Get_SampleSetSampleSeconds, DM_STRING);

    // Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}
    err |= USP_REGISTER_Object(SAMPLE_SET_ROOT ".{i}.Parameter.{i}", NULL, NULL, Notify_PsParamAdded,
                                                                     NULL, NULL, Notify_PsParamDeleted);
    err |= USP_REGISTER_Param_NumEntries(SAMPLE_SET_ROOT ".{i}.ParameterNumberOfEntries", SAMPLE_SET_ROOT ".{i}.Parameter.{i}");
    err |= USP_REGISTER_DBParam_Alias(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.Alias", NULL);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.Enable", "false", NULL, NotifyChange_PsParamEnable, DM_BOOL);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.Reference", "", Validate_PsParamReference, NotifyChange_PsParamReference, DM_STRING);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.SampleMode", "Current", Validate_PsParamSampleMode, NotifyChange_PsParamSampleMode, DM_STRING);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.CalculationMode", "Latest", Validate_PsParamCalculationMode, NotifyChange_PsParamCalculationMode, DM_STRING);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.LowThreshold", "0", NULL, NotifyChange_PsParamLowThreshold, DM_INT);
    err |= USP_REGISTER_DBParam_ReadWrite(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.HighThreshold", "0", NULL, NotifyChange_PsParamHighThreshold, DM_INT);
    err |= USP_REGISTER_VendorParam_ReadOnly(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.SampleSeconds", Get_PsParamSampleSeconds, DM_STRING);
    err |= USP_REGISTER_VendorParam_ReadOnly(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.SuspectData", Get_PsParamSuspectData, DM_STRING);
    err |= USP_REGISTER_VendorParam_ReadOnly(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.Values", Get_PsParamValues, DM_STRING);
    err |= USP_REGISTER_VendorParam_ReadOnly(SAMPLE_SET_ROOT ".{i}.Parameter.{i}.Failures", Get_PsParamFailures, DM_UINT);

    err |= USP_REGISTER_Object_UniqueKey(SAMPLE_SET_ROOT ".{i}", sample_set_unique_keys, NUM_ELEM(sample_set_unique_keys));
    err |= USP_REGISTER_Object_UniqueKey(SAMPLE_SET_ROOT ".{i}.Parameter.{i}", ps_param_unique_keys, NUM_ELEM(ps_param_unique_keys));

    // Register commands
    err |= USP_REGISTER_SyncOperation(SAMPLE_SET_ROOT ".{i}.ForceSample()", ForceSample);
    err |= USP_REGISTER_SyncOperation(SAMPLE_SET_ROOT ".{i}.ForceCollection()", ForceCollection);

    // Register Push! Event
    err |= USP_REGISTER_Event(SAMPLE_SET_PUSH_EVENT);
    err |= USP_REGISTER_EventArguments(SAMPLE_SET_PUSH_EVENT, push_event_args, NUM_ELEM(push_event_args));

    // Exit if any errors occurred
    if (err != USP_ERR_OK)
    {
        return USP_ERR_INTERNAL_ERROR;
    }

    // If the code gets here, then registration was successful
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** DEVICE_PERIODIC_STATS_Start
**
** Starts this component, seeding the sample sets from the database and starting collection on all enabled sample sets
**
** \param   None
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int DEVICE_PERIODIC_STATS_Start(void)
{
    int i;
    int err;
    int_vector_t iv;
    int instance;
    char path[MAX_DM_PATH];

    // Exit if unable to get the object instance numbers present in the sample set table
    INT_VECTOR_Init(&iv);
    err = DATA_MODEL_GetInstances(SAMPLE_SET_ROOT, &iv);
    if (err != USP_ERR_OK)
    {
        goto exit;
    }

    // Add all sample sets to the sample_sets array
    for (i=0; i < iv.num_entries; i++)
    {
        instance = iv.vector[i];
        err = ProcessSampleSetAdded(instance);
        if (err != USP_ERR_OK)
        {
            // If failed to add, then delete it
            USP_SNPRINTF(path, sizeof(path), "%s.%d", SAMPLE_SET_ROOT, instance);
            USP_LOG_Warning("%s: Deleting %s as it contained invalid parameters.", __FUNCTION__, path);
            err = DATA_MODEL_DeleteInstance(path, 0); // NOTE: This will cascade to delete from sample_sets array
            if (err != USP_ERR_OK)
            {
                goto exit;
            }
        }
    }

    err = USP_ERR_OK;

exit:
    INT_VECTOR_Destroy(&iv);
    return err;
}

/*********************************************************************//**
**
** DEVICE_PERIODIC_STATS_Stop
**
** Frees up all memory associated with this module
**
** \param   None
**
** \return  None
**
**************************************************************************/
void DEVICE_PERIODIC_STATS_Stop(void)
{
    int i;
    ps_sample_set_t *ss;

    // Iterate over all sample sets, deleting them (this stops them, and frees dynamic memory associated with them)
    for (i=0; i < PERIODIC_STATS_MAX_SAMPLE_SETS; i++)
    {
        ss = &sample_sets[i];
        if (ss->instance != INVALID)
        {
            ProcessSampleSetDeleted(ss);
        }
    }
}

/*********************************************************************//**
**
** DEVICE_PERIODIC_STATS_NotifyControllerDeleted
**
** Deletes all sample sets that were created by the specified controller, after the controller has been deleted
**
** \param   cont_instance - instance number of the controller in Device.LocalAgent.Controller.{i}
**
** \return  None
**
**************************************************************************/
void DEVICE_PERIODIC_STATS_NotifyControllerDeleted(int cont_instance)
{
    int i;
    int err;
    int instance;
    ps_sample_set_t *ss;
    char path[MAX_DM_PATH];
    char controller_path[MAX_DM_PATH];
    char *p;

    // Iterate over all sample sets, deleting all that were created by the specified controller
    for (i=0; i<PERIODIC_STATS_MAX_SAMPLE_SETS; i++)
    {
        ss = &sample_sets[i];

        // Skip if this sample set is not in use
        if (ss->instance == INVALID)
        {
            continue;
        }

        // Skip if unable to get Controller (value = reference to row in controller table). NOTE: This should never happen
        USP_SNPRINTF(path, sizeof(path), "%s.%d.Controller", SAMPLE_SET_ROOT, ss->instance);
        err = DATA_MODEL_GetParameterValue(path, controller_path, sizeof(controller_path), 0);
        if (err != USP_ERR_OK)
        {
            continue;
        }

        // Skip if no controller specified. This may occur if the sample set was created in the factory reset database
        if (controller_path[0] == '\0')
        {
            continue;
        }

        // Skip if unable to extract the instance number of the controller that created this sample set. NOTE: This should not happen
        // NOTE: We cannot use DM_ACCESS_ValidateReference() to convert the reference to an instance number, because it checks that
        // the controller instance in the reference still exists, and it doesn't by this time
        p = strrchr(controller_path, '.');
        if (p == NULL)
        {
            continue;
        }

        instance = atoi(&p[1]);
        if (instance==0)
        {
            continue;
        }

        // Delete this sample set, since the controller which created it was deleted
        if (instance == cont_instance)
        {
            USP_SNPRINTF(path, sizeof(path), "%s.%d", SAMPLE_SET_ROOT, ss->instance);
            DATA_MODEL_DeleteInstance(path, 0);        // NOTE: This will cascade to delete from sample_sets[] via the delete hook callback
        }
    }
}

/*********************************************************************//**
**
** DEVICE_PERIODIC_STATS_AllowConnect
**
** Called after acquiring NTP time to restart collection on all enabled sample sets,
** as the times at which sample intervals complete are aligned to absolute time
**
** \param   None
**
** \return  None
**
**************************************************************************/
void DEVICE_PERIODIC_STATS_AllowConnect(void)
{
    int i;
    ps_sample_set_t *ss;

    // Iterate over all sample sets, restarting all enabled sample sets
    for (i=0; i<PERIODIC_STATS_MAX_SAMPLE_SETS; i++)
    {
        ss = &sample_sets[i];
        if ((ss->instance != INVALID) && (ss->is_enabled))
        {
            RestartSampleSet(ss);
        }
    }
}

/*********************************************************************//**
**
** Validate_AddSampleSet
**
** Checks that an extra instance can be added to Device.PeriodicStatistics.SampleSet.{i}
**
** \param   req - pointer to structure identifying the object
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Validate_AddSampleSet(dm_req_t *req)
{
    int err;
    int num_instances;

    // Exit if unable to determine the number of instances in the sample set table
    err = DATA_MODEL_GetNumInstances(SAMPLE_SET_ROOT ".", &num_instances);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Exit if unable to add another sample set
    if (num_instances >= PERIODIC_STATS_MAX_SAMPLE_SETS)
    {
        USP_ERR_SetMessage("%s: Only a maximum of %d sample sets supported", __FUNCTION__, PERIODIC_STATS_MAX_SAMPLE_SETS);
        return USP_ERR_RESOURCES_EXCEEDED;
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Validate_SampleInterval
**
** Validates Device.PeriodicStatistics.SampleSet.{i}.SampleInterval
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Validate_SampleInterval(dm_req_t *req, char *value)
{
    return DM_ACCESS_ValidateRange_Unsigned(req, MAX(1, PERIODIC_STATS_MIN_SAMPLE_INTERVAL), UINT_MAX);
}

/*********************************************************************//**
**
** Validate_SampleSetName
**
** Validates the length and uniqueness of the sample set name
**
** \param   req - identifies the sample set
** \param   value - proposed name
**
** \return  USP_ERR_OK if valid, otherwise an error
**
**************************************************************************/
int Validate_SampleSetName(dm_req_t *req, char *value)
{
    if (strlen(value) > 128)
    {
        USP_ERR_SetMessage("%s: Name exceeds 128 characters", __FUNCTION__);
        return USP_ERR_INVALID_VALUE;
    }

    return ValidatePsUniqueKey(SAMPLE_SET_ROOT, inst1, "Name", value);
}

/*********************************************************************//**
**
** ValidatePsUniqueKey
**
** Checks a key against database instances, including uncommitted additions
**
** \param   table - table containing the instances
** \param   instance - instance being updated (excluded from the comparison)
** \param   name - name of the key parameter
** \param   value - proposed key value
**
** \return  USP_ERR_OK if unique, otherwise an error
**
**************************************************************************/
int ValidatePsUniqueKey(char *table, int instance, char *name, char *value)
{
    int i;
    int err;
    int_vector_t iv;
    char path[MAX_DM_PATH];
    char current[MAX_DM_VALUE_LEN];

    INT_VECTOR_Init(&iv);
    err = DATA_MODEL_GetInstances(table, &iv);
    if (err != USP_ERR_OK)
    {
        goto exit;
    }

    for (i=0; i < iv.num_entries; i++)
    {
        if (iv.vector[i] == instance)
        {
            continue;
        }
        USP_SNPRINTF(path, sizeof(path), "%s.%d.%s", table, iv.vector[i], name);
        err = DATA_MODEL_GetParameterValue(path, current, sizeof(current), 0);
        if (err != USP_ERR_OK)
        {
            goto exit;
        }
        if (strcmp(current, value) == 0)
        {
            USP_ERR_SetMessage("%s: %s conflicts with %s", __FUNCTION__, name, path);
            err = USP_ERR_UNIQUE_KEY_CONFLICT;
            goto exit;
        }
    }

exit:
    INT_VECTOR_Destroy(&iv);
    return err;
}

/*********************************************************************//**
**
** Validate_ReportSamples
**
** Validates Device.PeriodicStatistics.SampleSet.{i}.ReportSamples
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Validate_ReportSamples(dm_req_t *req, char *value)
{
    return DM_ACCESS_ValidateRange_Unsigned(req, 1, PERIODIC_STATS_MAX_REPORT_SAMPLES);
}

/*********************************************************************//**
**
** Validate_FetchSamples
**
** Validates Device.PeriodicStatistics.SampleSet.{i}.FetchSamples
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Validate_FetchSamples(dm_req_t *req, char *value)
{
    return DM_ACCESS_ValidateRange_Unsigned(req, 1, UINT_MAX);
}

/*********************************************************************//**
**
** Validate_PsParamReference
**
** Validates Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.Reference
** NOTE: The referenced parameter is not required to exist in the data model at the time it is set
**       (it may be provided by a USP Service that has not registered yet). Reads of a parameter that
**       does not exist are treated as having collected no data.
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Validate_PsParamReference(dm_req_t *req, char *value)
{
    int len;
    int err;
    char table[MAX_DM_PATH];

    USP_SNPRINTF(table, sizeof(table), "%s.%d.Parameter", SAMPLE_SET_ROOT, inst1);
    err = ValidatePsUniqueKey(table, inst2, "Reference", value);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Exit if the reference is empty (this is the default when a row is created)
    if (*value == '\0')
    {
        return USP_ERR_OK;
    }

    // Exit if the path does not start with 'Device.'
    if (strncmp(value, dm_root, dm_root_len) != 0)
    {
        USP_ERR_SetMessage("%s: Reference (%s) must start with '%s'", __FUNCTION__, value, dm_root);
        return USP_ERR_INVALID_PATH;
    }

    // Exit if the path contains a wildcard, search expression or reference follow, as a reference must be to a single parameter
    if (strpbrk(value, "*[]+#") != NULL)
    {
        USP_ERR_SetMessage("%s: Reference (%s) must be a path to a single parameter", __FUNCTION__, value);
        return USP_ERR_INVALID_PATH;
    }

    // Exit if the path does not end in a parameter name
    len = strlen(value);
    if (len >= MAX_DM_PATH)
    {
        USP_ERR_SetMessage("%s: Reference is too long (maximum %d characters)", __FUNCTION__, MAX_DM_PATH-1);
        return USP_ERR_INVALID_VALUE;
    }

    if ((value[len-1] == '.') || (strpbrk(value, "()!") != NULL))
    {
        USP_ERR_SetMessage("%s: Reference (%s) must be a path to a parameter, not an object", __FUNCTION__, value);
        return USP_ERR_INVALID_PATH;
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Validate_PsParamSampleMode
**
** Validates Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.SampleMode
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Validate_PsParamSampleMode(dm_req_t *req, char *value)
{
    sample_mode_t mode;

    mode = TEXT_UTILS_StringToEnum(value, sample_modes, NUM_ELEM(sample_modes));
    if (mode == INVALID)
    {
        USP_ERR_SetMessage("%s: Invalid or unsupported SampleMode (%s)", __FUNCTION__, value);
        return USP_ERR_INVALID_VALUE;
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Validate_PsParamCalculationMode
**
** Validates Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.CalculationMode
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Validate_PsParamCalculationMode(dm_req_t *req, char *value)
{
    calc_mode_t mode;

    mode = TEXT_UTILS_StringToEnum(value, calc_modes, NUM_ELEM(calc_modes));
    if (mode == INVALID)
    {
        USP_ERR_SetMessage("%s: Invalid or unsupported CalculationMode (%s)", __FUNCTION__, value);
        return USP_ERR_INVALID_VALUE;
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** NotifyChange_SampleSetEnable
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.Enable is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_SampleSetEnable(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;
    int err;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);

    // Exit if enable has not changed
    if (val_bool == ss->is_enabled)
    {
        return USP_ERR_OK;
    }
    ss->is_enabled = val_bool;

    // Exit if disabling the sample set
    if (ss->is_enabled == false)
    {
        StopSampleSet(ss);
        return USP_ERR_OK;
    }

    // Exit if unable to start collection on the sample set
    err = StartSampleSet(ss);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** NotifyChange_SampleInterval
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.SampleInterval is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_SampleInterval(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    ss->sample_interval = val_uint;

    // Changing the sample interval discards all stored samples and begins a new sample interval
    return RestartSampleSet(ss);
}

/*********************************************************************//**
**
** NotifyChange_ReportSamples
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.ReportSamples is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_ReportSamples(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    ss->report_samples = val_uint;

    // Truncate the stored samples, if there are now more stored than should be reported
    if (ss->num_samples > (int)ss->report_samples)
    {
        DropOldestSamples(ss, ss->num_samples - ss->report_samples);
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** NotifyChange_SampleSetTimeReference
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.TimeReference is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_SampleSetTimeReference(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    ss->time_reference = val_datetime;

    // Changing the time reference discards all stored samples and begins a new sample interval
    return RestartSampleSet(ss);
}

/*********************************************************************//**
**
** NotifyChange_FetchSamples
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.FetchSamples is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_FetchSamples(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    ss->fetch_samples = val_uint;

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** NotifyChange_PsParamEnable
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.Enable is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_PsParamEnable(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);

    // Exit if enable has not changed
    if (val_bool == pp->is_enabled)
    {
        return USP_ERR_OK;
    }
    pp->is_enabled = val_bool;

    // Retain the failure count when disabling; enabling starts a new collection for this parameter
    if (pp->is_enabled)
    {
        ClearPsParamStats(pp, ss->num_samples, ss->num_samples);
        ResetPsParamCollection(pp);
    }
    else
    {
        ResetPsParamInterval(pp);
    }

    // The set of parameters requiring internal sampling may have changed
    return ScheduleNextTick(ss);
}

/*********************************************************************//**
**
** NotifyChange_PsParamReference
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.Reference is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_PsParamReference(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);
    USP_SNPRINTF(pp->reference, sizeof(pp->reference), "%s", value);

    // Any statistics collected so far were for a different parameter, so discard them
    ClearPsParamStats(pp, ss->num_samples, ss->num_samples);
    ResetPsParamCollection(pp);

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** NotifyChange_PsParamSampleMode
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.SampleMode is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_PsParamSampleMode(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);
    pp->sample_mode = TEXT_UTILS_StringToEnum(value, sample_modes, NUM_ELEM(sample_modes));

    // The values accumulated so far in this sample interval were calculated using a different mode, so discard them
    ResetPsParamInterval(pp);

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** NotifyChange_PsParamCalculationMode
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.CalculationMode is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_PsParamCalculationMode(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);
    pp->calc_mode = TEXT_UTILS_StringToEnum(value, calc_modes, NUM_ELEM(calc_modes));

    // The values accumulated so far in this sample interval were calculated using a different mode, so discard them
    ResetPsParamInterval(pp);

    // The set of parameters requiring internal sampling may have changed
    return ScheduleNextTick(ss);
}

/*********************************************************************//**
**
** NotifyChange_PsParamLowThreshold
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.LowThreshold is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_PsParamLowThreshold(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);
    pp->low_threshold = val_int;
    pp->threshold_state = kThresholdState_Unknown;

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** NotifyChange_PsParamHighThreshold
**
** Called whenever Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.HighThreshold is changed
**
** \param   req - pointer to structure identifying the parameter
** \param   value - value that the controller would like to set the parameter to
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int NotifyChange_PsParamHighThreshold(dm_req_t *req, char *value)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);
    pp->high_threshold = val_int;
    pp->threshold_state = kThresholdState_Unknown;

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Notify_SampleSetAdded
**
** Called whenever a new sample set (Device.PeriodicStatistics.SampleSet.{i}) is added
**
** \param   req - pointer to structure identifying the instance
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Notify_SampleSetAdded(dm_req_t *req)
{
    return ProcessSampleSetAdded(inst1);
}

/*********************************************************************//**
**
** Notify_SampleSetDeleted
**
** Called whenever a sample set (Device.PeriodicStatistics.SampleSet.{i}) is deleted
**
** \param   req - pointer to structure identifying the instance
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Notify_SampleSetDeleted(dm_req_t *req)
{
    ps_sample_set_t *ss;

    ss = FindSampleSet(inst1);
    if (ss != NULL)
    {
        ProcessSampleSetDeleted(ss);
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Notify_PsParamAdded
**
** Called whenever a new parameter (Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}) is added
**
** \param   req - pointer to structure identifying the instance
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Notify_PsParamAdded(dm_req_t *req)
{
    ps_sample_set_t *ss;
    int err;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);

    // Exit if unable to add the parameter to the sample set
    err = ProcessPsParamAdded(ss, inst2);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // The set of parameters requiring internal sampling may have changed
    return ScheduleNextTick(ss);
}

/*********************************************************************//**
**
** Notify_PsParamDeleted
**
** Called whenever a parameter (Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}) is deleted
**
** \param   req - pointer to structure identifying the instance
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Notify_PsParamDeleted(dm_req_t *req)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    // Exit if the sample set has already been deleted (cascaded delete of the whole sample set)
    ss = FindSampleSet(inst1);
    if (ss == NULL)
    {
        return USP_ERR_OK;
    }

    pp = FindPsParam(ss, inst2);
    if (pp != NULL)
    {
        ProcessPsParamDeleted(ss, pp);
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Get_ReportStartTime
**
** Gets the value of Device.PeriodicStatistics.SampleSet.{i}.ReportStartTime
**
** \param   req - pointer to structure identifying the parameter
** \param   buf - pointer to buffer into which to return the value of the parameter
** \param   len - length of buffer
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Get_ReportStartTime(dm_req_t *req, char *buf, int len)
{
    ps_sample_set_t *ss;
    time_t start_time;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);

    // The report start time is the start of the oldest stored sample (if any)
    start_time = UNKNOWN_TIME;
    if (ss->num_samples > 0)
    {
        start_time = ss->samples[0].start_time;
    }

    iso8601_from_unix_time(start_time, buf, len);
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Get_ReportEndTime
**
** Gets the value of Device.PeriodicStatistics.SampleSet.{i}.ReportEndTime
**
** \param   req - pointer to structure identifying the parameter
** \param   buf - pointer to buffer into which to return the value of the parameter
** \param   len - length of buffer
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Get_ReportEndTime(dm_req_t *req, char *buf, int len)
{
    ps_sample_set_t *ss;
    time_t end_time;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);

    // The report end time is the end of the most recent stored sample (if any)
    end_time = UNKNOWN_TIME;
    if (ss->num_samples > 0)
    {
        end_time = ss->samples[ss->num_samples-1].end_time;
    }

    iso8601_from_unix_time(end_time, buf, len);
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Get_SampleSetSampleSeconds
**
** Gets the value of Device.PeriodicStatistics.SampleSet.{i}.SampleSeconds
**
** \param   req - pointer to structure identifying the parameter
** \param   buf - pointer to buffer into which to return the value of the parameter
** \param   len - length of buffer
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Get_SampleSetSampleSeconds(dm_req_t *req, char *buf, int len)
{
    ps_sample_set_t *ss;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);

    FormSampleSetSampleSeconds(ss, buf, len);
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Get_PsParamSampleSeconds
**
** Gets the value of Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.SampleSeconds
**
** \param   req - pointer to structure identifying the parameter
** \param   buf - pointer to buffer into which to return the value of the parameter
** \param   len - length of buffer
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Get_PsParamSampleSeconds(dm_req_t *req, char *buf, int len)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);

    FormPsParamSampleSeconds(ss, pp, buf, len);
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Get_PsParamSuspectData
**
** Gets the value of Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.SuspectData
**
** \param   req - pointer to structure identifying the parameter
** \param   buf - pointer to buffer into which to return the value of the parameter
** \param   len - length of buffer
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Get_PsParamSuspectData(dm_req_t *req, char *buf, int len)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);

    FormPsParamSuspectData(ss, pp, buf, len);
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** Get_PsParamValues
**
** Gets the value of Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.Values
**
** \param   req - pointer to structure identifying the parameter
** \param   buf - pointer to buffer into which to return the value of the parameter
** \param   len - length of buffer
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Get_PsParamValues(dm_req_t *req, char *buf, int len)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);

    return FormPsParamValues(ss, pp, buf, len);
}

/*********************************************************************//**
**
** Get_PsParamFailures
**
** Gets the value of Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.Failures
**
** \param   req - pointer to structure identifying the parameter
** \param   buf - pointer to buffer into which to return the value of the parameter
** \param   len - length of buffer
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int Get_PsParamFailures(dm_req_t *req, char *buf, int len)
{
    ps_sample_set_t *ss;
    ps_param_t *pp;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);
    pp = FindPsParam(ss, inst2);
    USP_ASSERT(pp != NULL);

    USP_SNPRINTF(buf, len, "%u", pp->failures);
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** GetAuto_SampleSetController
**
** Function called when adding a new sample set row, to auto populate the name of the controller that created this sample set
** (This will be a reference to the controller who posted the AddRequest that caused this function to be called)
**
** \param   req - pointer to structure identifying the parameter
** \param   buf - pointer to buffer in which to return the auto populated value
** \param   len - length of return buffer
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int GetAuto_SampleSetController(dm_req_t *req, char *buf, int len)
{
    int instance;

    instance = MSG_HANDLER_GetMsgControllerInstance();
    USP_SNPRINTF(buf, len, "Device.LocalAgent.Controller.%d", instance);

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** ForceSample
**
** Implements Device.PeriodicStatistics.SampleSet.{i}.ForceSample()
** Forces the statistics for the sample interval in progress to be calculated and stored (as a partial sample)
** The partial sample is updated at the end of the sample interval
**
** \param   req - pointer to structure identifying the command
** \param   command_key - not used, OperationComplete events are not sent for synchronous commands
** \param   input_args - not used, this command has no input arguments
** \param   output_args - not used, this command has no output arguments
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int ForceSample(dm_req_t *req, char *command_key, kv_vector_t *input_args, kv_vector_t *output_args)
{
    ps_sample_set_t *ss;
    time_t now;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);

    // Exit if the sample set is not collecting statistics, as there is no sample in progress to force
    if (ss->is_enabled == false)
    {
        USP_ERR_SetMessage("%s: %s.%d is not enabled", __FUNCTION__, SAMPLE_SET_ROOT, inst1);
        return USP_ERR_COMMAND_FAILURE;
    }

    // Read the parameters now, and store the partial sample
    now = time(NULL);
    PreviewSample(ss, now);

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** ForceCollection
**
** Implements Device.PeriodicStatistics.SampleSet.{i}.ForceCollection()
** Performs the actions of ForceSample() followed by an immediate Push! event, regardless of Enable and FetchSamples
**
** \param   req - pointer to structure identifying the command
** \param   command_key - not used, OperationComplete events are not sent for synchronous commands
** \param   input_args - not used, this command has no input arguments
** \param   output_args - not used, this command has no output arguments
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int ForceCollection(dm_req_t *req, char *command_key, kv_vector_t *input_args, kv_vector_t *output_args)
{
    ps_sample_set_t *ss;
    int err;
    time_t now;
    bool was_enabled;

    ss = FindSampleSet(inst1);
    USP_ASSERT(ss != NULL);

    // If the sample set is not enabled, then temporarily start collection so that the parameters can be sampled
    was_enabled = ss->is_enabled;
    if (was_enabled == false)
    {
        ss->is_enabled = true;
        err = StartSampleSet(ss);
        if (err != USP_ERR_OK)
        {
            ss->is_enabled = false;
            return err;
        }
    }

    // Read the parameters now, store the partial sample and send it
    now = time(NULL);
    PreviewSample(ss, now);
    err = SendPushEvent(ss);

    // Stop collection again, if it was only started for this command
    // NOTE: The stored sample is retained until collection is next enabled
    if (was_enabled == false)
    {
        StopSampleSet(ss);
        ss->is_enabled = false;
    }

    return err;
}

/*********************************************************************//**
**
** ProcessSampleSetAdded
**
** Called when a new sample set has been added by a controller
** Also called at bootup to seed the sample_sets[] array
**
** \param   instance - instance number of the sample set that has been added
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int ProcessSampleSetAdded(int instance)
{
    int i;
    int err;
    char path[MAX_DM_PATH];
    ps_sample_set_t *ss;
    int_vector_t iv;

    // Exit if unable to find a free sample set
    // NOTE: This should never happen, as Validate_AddSampleSet() should have prevented this code from being called
    ss = FindFreeSampleSet();
    if (ss == NULL)
    {
        USP_ERR_SetMessage("%s: Unable to add a new sample set. Only %d sample sets supported", __FUNCTION__, PERIODIC_STATS_MAX_SAMPLE_SETS);
        return USP_ERR_INTERNAL_ERROR;
    }

    // Clear the sample set
    // NOTE: The slot is marked as in use from here, so that ProcessSampleSetDeleted() can be used to unwind on error
    memset(ss, 0, sizeof(ps_sample_set_t));
    ss->instance = instance;
    INT_VECTOR_Init(&iv);

    // Exit if unable to get the Enable for this sample set
    USP_SNPRINTF(path, sizeof(path), "%s.%d.Enable", SAMPLE_SET_ROOT, instance);
    err = DM_ACCESS_GetBool(path, &ss->is_enabled);
    if (err != USP_ERR_OK)
    {
        goto exit;
    }

    // Exit if unable to get the SampleInterval for this sample set
    USP_SNPRINTF(path, sizeof(path), "%s.%d.SampleInterval", SAMPLE_SET_ROOT, instance);
    err = DM_ACCESS_GetUnsigned(path, &ss->sample_interval);
    if (err != USP_ERR_OK)
    {
        goto exit;
    }

    // Exit if unable to get the ReportSamples for this sample set
    USP_SNPRINTF(path, sizeof(path), "%s.%d.ReportSamples", SAMPLE_SET_ROOT, instance);
    err = DM_ACCESS_GetUnsigned(path, &ss->report_samples);
    if (err != USP_ERR_OK)
    {
        goto exit;
    }

    // Exit if unable to get the TimeReference for this sample set
    USP_SNPRINTF(path, sizeof(path), "%s.%d.TimeReference", SAMPLE_SET_ROOT, instance);
    err = DM_ACCESS_GetDateTime(path, &ss->time_reference);
    if (err != USP_ERR_OK)
    {
        goto exit;
    }

    // Exit if unable to get the FetchSamples for this sample set
    USP_SNPRINTF(path, sizeof(path), "%s.%d.FetchSamples", SAMPLE_SET_ROOT, instance);
    err = DM_ACCESS_GetUnsigned(path, &ss->fetch_samples);
    if (err != USP_ERR_OK)
    {
        goto exit;
    }

    // Database defaults and factory reset files can bypass the write validators
    if ((ss->sample_interval < MAX(1, PERIODIC_STATS_MIN_SAMPLE_INTERVAL)) ||
        (ss->report_samples == 0) || (ss->report_samples > PERIODIC_STATS_MAX_REPORT_SAMPLES) ||
        (ss->fetch_samples == 0))
    {
        USP_ERR_SetMessage("%s: Invalid sampling limits for %s.%d", __FUNCTION__, SAMPLE_SET_ROOT, instance);
        err = USP_ERR_INVALID_VALUE;
        goto exit;
    }

    // Exit if unable to get the instance numbers of the parameters in this sample set
    USP_SNPRINTF(path, sizeof(path), "%s.%d.Parameter", SAMPLE_SET_ROOT, instance);
    err = DATA_MODEL_GetInstances(path, &iv);
    if (err != USP_ERR_OK)
    {
        goto exit;
    }

    // Exit if unable to add all parameters to this sample set
    for (i=0; i < iv.num_entries; i++)
    {
        err = ProcessPsParamAdded(ss, iv.vector[i]);
        if (err != USP_ERR_OK)
        {
            goto exit;
        }
    }

    // Start collection, if enabled
    if (ss->is_enabled)
    {
        // Exit if unable to start collection
        err = StartSampleSet(ss);
        if (err != USP_ERR_OK)
        {
            ss->is_enabled = false;     // Collection did not start, so there is no sync timer to remove
            goto exit;
        }
    }

    err = USP_ERR_OK;

exit:
    INT_VECTOR_Destroy(&iv);

    // Free the slot, if an error occurred
    if (err != USP_ERR_OK)
    {
        ss->is_enabled = false;         // Collection has not been started yet, so there is no sync timer to remove
        ProcessSampleSetDeleted(ss);
    }

    return err;
}

/*********************************************************************//**
**
** ProcessSampleSetDeleted
**
** Called to stop collection on a sample set and free all memory associated with it
**
** \param   ss - pointer to sample set
**
** \return  None
**
**************************************************************************/
void ProcessSampleSetDeleted(ps_sample_set_t *ss)
{
    int i;
    ps_param_t *pp;

    // Stop collection, if started
    if (ss->is_enabled)
    {
        StopSampleSet(ss);
    }

    // Free all stored samples and parameters
    DiscardSamples(ss);
    for (i=0; i < ss->num_params; i++)
    {
        pp = &ss->params[i];
        USP_SAFE_FREE(pp->last_str);
    }
    USP_SAFE_FREE(ss->params);
    ss->num_params = 0;

    // Mark slot as not in use
    ss->instance = INVALID;
}

/*********************************************************************//**
**
** ProcessPsParamAdded
**
** Called when a new parameter has been added to a sample set by a controller
** Also called when seeding a sample set from the database
**
** \param   ss - pointer to sample set which the parameter is being added to
** \param   instance - instance number of the parameter that has been added
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int ProcessPsParamAdded(ps_sample_set_t *ss, int instance)
{
    int err;
    ps_param_t *pp;
    int new_num_entries;

    // Add a new parameter to the end of the sample set's array of parameters
    new_num_entries = ss->num_params + 1;
    ss->params = USP_REALLOC(ss->params, new_num_entries*sizeof(ps_param_t));
    pp = &ss->params[ss->num_params];
    memset(pp, 0, sizeof(ps_param_t));
    pp->instance = instance;

    // Exit if unable to read the configuration of the parameter from the database
    err = ReadPsParamConfig(ss, pp);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Allocate the statistics for this parameter, one for each sample currently stored by the sample set
    ClearPsParamStats(pp, 0, ss->num_samples);
    ResetPsParamCollection(pp);
    ss->num_params = new_num_entries;

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** ProcessPsParamDeleted
**
** Called to remove a parameter from a sample set, freeing all memory associated with it
**
** \param   ss - pointer to sample set which the parameter is being removed from
** \param   pp - pointer to parameter to remove
**
** \return  None
**
**************************************************************************/
void ProcessPsParamDeleted(ps_sample_set_t *ss, ps_param_t *pp)
{
    int index;
    int num_after;

    // Free all memory associated with the parameter
    ClearPsParamStats(pp, ss->num_samples, 0);
    USP_SAFE_FREE(pp->last_str);

    // Remove the parameter from the array, by moving all parameters after it down by one
    index = pp - ss->params;
    num_after = ss->num_params - index - 1;
    if (num_after > 0)
    {
        memmove(&ss->params[index], &ss->params[index+1], num_after*sizeof(ps_param_t));
    }
    ss->num_params--;
}

/*********************************************************************//**
**
** ReadPsParamConfig
**
** Reads the configuration of the specified parameter from the database into the parameter structure
**
** \param   ss - pointer to sample set containing the parameter
** \param   pp - pointer to parameter structure to update. Its instance number must already have been set.
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int ReadPsParamConfig(ps_sample_set_t *ss, ps_param_t *pp)
{
    int err;
    char path[MAX_DM_PATH];
    char prefix[MAX_DM_PATH];

    USP_SNPRINTF(prefix, sizeof(prefix), "%s.%d.Parameter.%d", SAMPLE_SET_ROOT, ss->instance, pp->instance);

    // Exit if unable to get the Enable for this parameter
    USP_SNPRINTF(path, sizeof(path), "%s.Enable", prefix);
    err = DM_ACCESS_GetBool(path, &pp->is_enabled);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Exit if unable to get the Reference for this parameter
    USP_SNPRINTF(path, sizeof(path), "%s.Reference", prefix);
    err = DATA_MODEL_GetParameterValue(path, pp->reference, sizeof(pp->reference), 0);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Exit if unable to get the SampleMode for this parameter
    USP_SNPRINTF(path, sizeof(path), "%s.SampleMode", prefix);
    err = DM_ACCESS_GetEnum(path, &pp->sample_mode, sample_modes, NUM_ELEM(sample_modes));
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Exit if unable to get the CalculationMode for this parameter
    USP_SNPRINTF(path, sizeof(path), "%s.CalculationMode", prefix);
    err = DM_ACCESS_GetEnum(path, &pp->calc_mode, calc_modes, NUM_ELEM(calc_modes));
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Exit if unable to get the LowThreshold for this parameter
    USP_SNPRINTF(path, sizeof(path), "%s.LowThreshold", prefix);
    err = DM_ACCESS_GetInteger(path, &pp->low_threshold);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Exit if unable to get the HighThreshold for this parameter
    USP_SNPRINTF(path, sizeof(path), "%s.HighThreshold", prefix);
    err = DM_ACCESS_GetInteger(path, &pp->high_threshold);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** StartSampleSet
**
** Starts collection of statistics on the specified sample set
** All stored samples are discarded and the first sample interval begins immediately
**
** \param   ss - pointer to sample set
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int StartSampleSet(ps_sample_set_t *ss)
{
    int i;
    int err;
    time_t now;
    unsigned wait_time;

    // Discard all stored samples, and start collection on all parameters afresh
    DiscardSamples(ss);
    for (i=0; i < ss->num_params; i++)
    {
        ResetPsParamCollection(&ss->params[i]);
    }

    // If no time reference has been specified, then align sample intervals to the time collection was enabled
    now = time(NULL);
    ss->effective_time_reference = ss->time_reference;
    if ((ss->time_reference == UNKNOWN_TIME) || (DEVICE_CONTROLLER_CanMtpConnect() == false))
    {
        ss->effective_time_reference = now;
    }

    // Determine when the first sample interval completes
    wait_time = CalcWaitTimeToNextInterval(ss->sample_interval, ss->effective_time_reference);
    ss->interval_start_time = now;
    ss->interval_end_time = now + wait_time;
    ss->last_tick_time = now;
    ss->is_forced = false;

    // Read the parameters now, to establish their values at the start of the sample interval
    SampleAllParams(ss, now);

    // Exit if unable to start this sample set's sync timer
    err = SYNC_TIMER_Add(ProcessSampleSet, ss->instance, ss->interval_end_time);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    return ScheduleNextTick(ss);
}

/*********************************************************************//**
**
** StopSampleSet
**
** Stops collection of statistics on the specified sample set
** NOTE: Stored samples are retained (until collection is next enabled)
**
** \param   ss - pointer to sample set
**
** \return  None
**
**************************************************************************/
void StopSampleSet(ps_sample_set_t *ss)
{
    int i;

    // Discard the values accumulated for the sample interval in progress
    for (i=0; i < ss->num_params; i++)
    {
        ResetPsParamInterval(&ss->params[i]);
    }

    SYNC_TIMER_Remove(ProcessSampleSet, ss->instance);
}

/*********************************************************************//**
**
** RestartSampleSet
**
** Restarts collection of statistics on the specified sample set, if it is enabled
** All stored samples are discarded and the first sample interval begins immediately
**
** \param   ss - pointer to sample set
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int RestartSampleSet(ps_sample_set_t *ss)
{
    // Exit if the sample set is not collecting
    if (ss->is_enabled == false)
    {
        return USP_ERR_OK;
    }

    StopSampleSet(ss);
    return StartSampleSet(ss);
}

/*********************************************************************//**
**
** ProcessSampleSet
**
** Called by the sync timer when it is time to read the parameters of a sample set
** (either at the end of the sample interval, or at an internal sample interval)
**
** \param   id - instance number of the sample set in Device.PeriodicStatistics.SampleSet.{i}
**
** \return  None
**
**************************************************************************/
void ProcessSampleSet(int id)
{
    ps_sample_set_t *ss;
    time_t now;
    time_t tick_time;

    // Exit if unable to find the sample set
    // NOTE: This should never occur if the software is working correctly
    ss = FindSampleSet(id);
    if (ss == NULL)
    {
        return;
    }

    // Read the parameters
    // NOTE: If the timer has fired late, the parameters are treated as having been read at the scheduled end of the sample interval
    now = time(NULL);
    tick_time = MIN(now, ss->interval_end_time);
    SampleAllParams(ss, tick_time);

    // Complete the sample interval, if it is time to
    if (now >= ss->interval_end_time)
    {
        CompleteInterval(ss);
    }

    ScheduleNextTick(ss);
}

/*********************************************************************//**
**
** SampleAllParams
**
** Reads all enabled parameters in the sample set and accumulates their values into the statistics for the sample interval in progress
**
** \param   ss - pointer to sample set
** \param   tick_time - time at which the parameters are considered to have been read
**
** \return  None
**
**************************************************************************/
void SampleAllParams(ps_sample_set_t *ss, time_t tick_time)
{
    int i;
    int err;
    ps_param_t *pp;
    group_get_vector_t ggv;
    group_get_entry_t *gge;
    int_vector_t param_indexes;   // Index of the parameter in ss->params[] for each entry in the group get vector
    combined_role_t *role;
    combined_role_t combined_role;
    int cont_instance;
    unsigned flags;
    unsigned short permissions;
    int group_id;
    unsigned type_flags;
    char *value;

    // Exit if unable to determine the role to use when reading the parameters
    err = CalcSampleSetCombinedRole(ss, &role, &combined_role, &cont_instance);
    if (err != USP_ERR_OK)
    {
        for (i=0; i < ss->num_params; i++)
        {
            pp = &ss->params[i];
            if (pp->is_enabled)
            {
                AccumulateSample(pp, NULL, 0);
                pp->last_sample_time = tick_time;
            }
        }
        ss->last_tick_time = tick_time;
        return;
    }

    // Number of seconds since the parameters were last read
    ss->last_tick_time = tick_time;

    // Iterate over all parameters, adding all that are enabled and readable to the group get vector
    GROUP_GET_VECTOR_Init(&ggv);
    INT_VECTOR_Init(&param_indexes);
    for (i=0; i < ss->num_params; i++)
    {
        // Skip this parameter if it is not enabled
        pp = &ss->params[i];
        if (pp->is_enabled == false)
        {
            continue;
        }

        // Treat this parameter as unreadable, if it does not exist in the data model or the role is not permitted to read it
        flags = DATA_MODEL_GetPathProperties(pp->reference, role, &permissions, &group_id, &type_flags, DONT_LOG_ERRORS);
        if (((flags & PP_IS_PARAMETER) == 0) || ((flags & PP_INSTANCE_NUMBERS_EXIST) == 0) || ((permissions & PERMIT_GET) == 0))
        {
            AccumulateSample(pp, NULL, 0);
            pp->last_sample_time = tick_time;
            continue;
        }

        pp->is_numeric = (type_flags & (DM_INT | DM_UINT | DM_ULONG | DM_LONG | DM_DECIMAL)) ? true : false;
        GROUP_GET_VECTOR_Add(&ggv, pp->reference, group_id);
        INT_VECTOR_Add(&param_indexes, i);
    }

    // Get all parameters
    GROUP_GET_VECTOR_GetValues(&ggv);

    // Accumulate the value of each parameter read
    for (i=0; i < ggv.num_entries; i++)
    {
        gge = &ggv.vector[i];
        pp = &ss->params[ param_indexes.vector[i] ];
        value = (gge->err_code == USP_ERR_OK) ? gge->value : NULL;
        AccumulateSample(pp, value, (tick_time > pp->last_sample_time) ? tick_time - pp->last_sample_time : 0);
        pp->last_sample_time = tick_time;
    }

    GROUP_GET_VECTOR_Destroy(&ggv);
    INT_VECTOR_Destroy(&param_indexes);
}

/*********************************************************************//**
**
** PreviewSample
**
** Stores a partial sample without changing the accumulators or internal sampling schedule
**
** \param   ss - pointer to sample set
** \param   now - time at which the preview is requested
**
** \return  None
**
**************************************************************************/
void PreviewSample(ps_sample_set_t *ss, time_t now)
{
    int i;
    ps_param_t *saved;
    ps_param_t *pp;
    time_t last_tick_time;

    // Complete an overdue interval before previewing the current one
    if (now >= ss->interval_end_time)
    {
        ProcessSampleSet(ss->instance);
    }

    // Save collection state; StoreSample() may reallocate the separate statistics arrays
    last_tick_time = ss->last_tick_time;
    saved = NULL;
    if (ss->num_params > 0)
    {
        saved = USP_MALLOC(ss->num_params * sizeof(ps_param_t));
        memcpy(saved, ss->params, ss->num_params * sizeof(ps_param_t));
    }
    for (i=0; i < ss->num_params; i++)
    {
        pp = &ss->params[i];
        pp->last_str = (pp->last_str == NULL) ? NULL : USP_STRDUP(pp->last_str);
    }

    SampleAllParams(ss, now);
    StoreSample(ss, now, true);

    // Restore regular sampling state, retaining the newly stored preview and any threshold transitions
    for (i=0; i < ss->num_params; i++)
    {
        pp = &ss->params[i];
        saved[i].stats = pp->stats;
        saved[i].failures = pp->failures;
        saved[i].threshold_state = pp->threshold_state;
        USP_SAFE_FREE(pp->last_str);
        *pp = saved[i];
    }
    USP_SAFE_FREE(saved);
    ss->last_tick_time = last_tick_time;
}

/*********************************************************************//**
**
** AccumulateSample
**
** Accumulates a value read for a parameter into the statistics for the sample interval in progress
**
** \param   pp - pointer to parameter
** \param   value - value read for the parameter, or NULL if the parameter could not be read
** \param   seconds - number of seconds since the parameter was last read
**
** \return  None
**
**************************************************************************/
void AccumulateSample(ps_param_t *pp, char *value, unsigned seconds)
{
    int err;
    double raw;
    double sampled;

    // Exit if the parameter could not be read. No data has been collected for this period
    if (value == NULL)
    {
        pp->is_suspect = pp->have_stat;
        pp->read_failed = true;
        pp->last_read_ok = false;
        pp->have_start_value = false;
        return;
    }

    // Data has been collected for this period, but if an earlier read in this sample interval failed, then the statistic is suspect
    pp->seconds_collected += seconds;
    if (pp->read_failed)
    {
        pp->is_suspect = true;
    }

    // Non numeric parameters only support the Current sample mode and Latest calculation mode
    if (pp->is_numeric == false)
    {
        USP_SAFE_FREE(pp->last_str);
        pp->last_str = USP_STRDUP(value);
        pp->last_read_ok = true;
        pp->have_stat = true;
        return;
    }

    // Treat the parameter as unreadable if its value cannot be converted to a number
    err = TEXT_UTILS_StringToDouble(value, &raw);
    if ((err != USP_ERR_OK) || (isfinite(raw) == false))
    {
        pp->seconds_collected -= seconds;
        pp->is_suspect = pp->have_stat;
        pp->read_failed = true;
        pp->last_read_ok = false;
        pp->have_start_value = false;
        return;
    }
    pp->last_raw = raw;
    pp->last_read_ok = true;

    // Apply the sample mode
    sampled = raw;
    if (pp->sample_mode == kSampleMode_Change)
    {
        // Exit if this is the first read since the start of the interval, as no change can be calculated yet
        if (pp->have_start_value == false)
        {
            pp->seconds_collected -= seconds;
            pp->start_value = raw;
            pp->have_start_value = true;
            return;
        }

        // A decrease in value indicates that the parameter was reset during the interval, so the statistic is suspect
        sampled = raw - pp->start_value;
        if (sampled < 0)
        {
            pp->is_suspect = true;
        }

        // For the Latest calculation mode, the internal sample interval is the whole sample interval, so the start value
        // is only updated at the end of the sample interval (in ResetPsParamInterval)
        if (pp->calc_mode != kCalcMode_Latest)
        {
            pp->start_value = raw;
        }
    }

    // Accumulate the sampled value
    if (pp->have_stat == false)
    {
        pp->minimum = sampled;
        pp->maximum = sampled;
        pp->sum = 0;
        pp->count = 0;
        pp->have_stat = true;
    }
    pp->latest = sampled;
    pp->minimum = MIN(pp->minimum, sampled);
    pp->maximum = MAX(pp->maximum, sampled);
    pp->sum += sampled;
    pp->count++;

    UpdateThresholdState(pp, sampled);
}

/*********************************************************************//**
**
** UpdateThresholdState
**
** Updates the parameter's threshold state based on a newly sampled value, incrementing Failures if the state
** transitioned from 'in range' to 'out of range', or between 'out of range (low)' and 'out of range (high)'
**
** \param   pp - pointer to parameter
** \param   sampled - newly sampled value (after SampleMode has been applied)
**
** \return  None
**
**************************************************************************/
void UpdateThresholdState(ps_param_t *pp, double sampled)
{
    threshold_state_t new_state;

    // Exit if the threshold/failure mechanism is disabled
    if (pp->low_threshold == pp->high_threshold)
    {
        return;
    }

    // Determine the new state
    new_state = CalcThresholdState(pp, sampled);

    // Count the transition, if it is one of the transitions that count as a failure
    switch(pp->threshold_state)
    {
        case kThresholdState_InRange:
            if (new_state != kThresholdState_InRange)
            {
                pp->failures++;
            }
            break;

        case kThresholdState_Low:
            if (new_state == kThresholdState_High)
            {
                pp->failures++;
            }
            break;

        case kThresholdState_High:
            if (new_state == kThresholdState_Low)
            {
                pp->failures++;
            }
            break;

        default:
        case kThresholdState_Unknown:
            // The first sample after enabling does not count as a transition
            break;
    }

    pp->threshold_state = new_state;
}

/*********************************************************************//**
**
** CalcThresholdState
**
** Determines whether a sampled value is in range, or out of range (low or high) with respect to the parameter's thresholds
**
** \param   pp - pointer to parameter
** \param   sampled - sampled value (after SampleMode has been applied)
**
** \return  threshold state of the sampled value
**
**************************************************************************/
threshold_state_t CalcThresholdState(ps_param_t *pp, double sampled)
{
    // Exit if the value is out of range (low)
    if (sampled <= pp->low_threshold)
    {
        return kThresholdState_Low;
    }

    // Exit if the value is out of range (high)
    if (sampled >= pp->high_threshold)
    {
        return kThresholdState_High;
    }

    return kThresholdState_InRange;
}

/*********************************************************************//**
**
** CompleteInterval
**
** Called at the end of a sample interval to store the statistics for the interval, send a Push! event (if it is time to),
** and begin the next sample interval
**
** \param   ss - pointer to sample set
**
** \return  None
**
**************************************************************************/
void CompleteInterval(ps_sample_set_t *ss)
{
    int i;
    time_t end_time;
    time_t now;
    unsigned wait_time;

    // Store the statistics for the sample interval
    // NOTE: If ForceSample() was called during this interval, the partial sample it stored is replaced with the full sample
    end_time = ss->interval_end_time;
    StoreSample(ss, end_time, false);

    // Send a Push! event if the end of this sample interval is a multiple of the fetch interval from the time reference
    if (ss->fetch_samples <= ss->report_samples)
    {
        if (IsFetchBoundary(ss, end_time))
        {
            SendPushEvent(ss);
        }
    }

    // Begin the next sample interval
    for (i=0; i < ss->num_params; i++)
    {
        ResetPsParamInterval(&ss->params[i]);
    }
    ss->is_forced = false;
    ss->interval_start_time = end_time;

    // Determine when the next sample interval completes
    // NOTE: If the timer fired late by more than a sample interval (eg because the system clock was stepped),
    // this skips forward to the next boundary after the current time
    now = time(NULL);
    ss->interval_end_time = end_time + ss->sample_interval;
    if (now >= ss->interval_end_time)
    {
        wait_time = CalcWaitTimeToNextInterval(ss->sample_interval, ss->effective_time_reference);
        ss->interval_end_time = now + wait_time;
        ss->interval_start_time = ss->interval_end_time - ss->sample_interval;
        ss->last_tick_time = now;
        for (i=0; i < ss->num_params; i++)
        {
            ss->params[i].have_start_value = false;
            ss->params[i].last_sample_time = now;
            ss->params[i].is_suspect = true;
        }
    }
}

/*********************************************************************//**
**
** StoreSample
**
** Stores the statistics for the sample interval in progress as the most recent sample in the sample set
** If the most recent sample is a partial sample (stored by ForceSample()), it is replaced, otherwise a new sample is appended
**
** \param   ss - pointer to sample set
** \param   end_time - time at which the sample ends
** \param   is_partial - set if the sample being stored is a partial sample (the sample interval has not completed)
**
** \return  None
**
**************************************************************************/
void StoreSample(ps_sample_set_t *ss, time_t end_time, bool is_partial)
{
    int i;
    int index;
    int new_num_entries;
    ps_param_t *pp;
    ps_sample_t *sample;

    // Append a new sample, unless replacing a partial sample stored earlier in this sample interval
    if (ss->is_forced == false)
    {
        // Drop the oldest sample, if the buffer is already full
        if (ss->num_samples >= (int)ss->report_samples)
        {
            DropOldestSamples(ss, ss->num_samples - ss->report_samples + 1);
        }

        // Extend the sample set's samples and the statistics of all of its parameters
        new_num_entries = ss->num_samples + 1;
        ss->samples = USP_REALLOC(ss->samples, new_num_entries*sizeof(ps_sample_t));
        for (i=0; i < ss->num_params; i++)
        {
            pp = &ss->params[i];
            pp->stats = USP_REALLOC(pp->stats, new_num_entries*sizeof(ps_stat_t));
            memset(&pp->stats[ss->num_samples], 0, sizeof(ps_stat_t));
        }
        ss->num_samples = new_num_entries;
    }

    // Fill in the most recent sample
    index = ss->num_samples - 1;
    sample = &ss->samples[index];
    sample->start_time = ss->interval_start_time;
    sample->end_time = end_time;
    for (i=0; i < ss->num_params; i++)
    {
        pp = &ss->params[i];
        USP_SAFE_FREE(pp->stats[index].value);
        CalcStat(pp, &pp->stats[index]);
    }

    ss->is_forced = is_partial;
}

/*********************************************************************//**
**
** CalcStat
**
** Calculates the statistic for a parameter from the values accumulated during the sample interval in progress
**
** \param   pp - pointer to parameter
** \param   stat - pointer to structure in which to store the statistic
**
** \return  None
**
**************************************************************************/
void CalcStat(ps_param_t *pp, ps_stat_t *stat)
{
    double result;
    char buf[64];

    memset(stat, 0, sizeof(ps_stat_t));
    stat->value = NULL;

    // Exit if no data was collected for this parameter during the sample interval (disabled, unreadable, or nothing sampled yet)
    if ((pp->is_enabled == false) || (pp->have_stat == false))
    {
        return;
    }

    stat->sample_seconds = pp->seconds_collected;
    stat->is_suspect = pp->is_suspect;

    // Exit if the parameter is non numeric, the statistic is just the latest value read
    if (pp->is_numeric == false)
    {
        stat->value = USP_STRDUP(pp->last_str);
        return;
    }

    // Apply the calculation mode
    switch(pp->calc_mode)
    {
        case kCalcMode_Minimum:
            result = pp->minimum;
            break;

        case kCalcMode_Maximum:
            result = pp->maximum;
            break;

        case kCalcMode_Average:
            result = pp->sum / pp->count;
            break;

        default:
        case kCalcMode_Latest:
            result = pp->latest;
            break;
    }

    FormatNumber(result, buf, sizeof(buf));
    stat->value = USP_STRDUP(buf);
}

/*********************************************************************//**
**
** ResetPsParamInterval
**
** Discards the values accumulated for a parameter during the sample interval in progress, ready for the next sample interval
** NOTE: The value last read is retained as the start value of the next sample interval (for the Change sample mode)
**
** \param   pp - pointer to parameter
**
** \return  None
**
**************************************************************************/
void ResetPsParamInterval(ps_param_t *pp)
{
    pp->have_stat = false;
    pp->latest = 0;
    pp->minimum = 0;
    pp->maximum = 0;
    pp->sum = 0;
    pp->count = 0;
    pp->read_failed = false;
    pp->is_suspect = false;
    pp->seconds_collected = 0;
    pp->last_sample_time = time(NULL);
    USP_SAFE_FREE(pp->last_str);

    // The next internal sample interval starts from the value last read
    pp->have_start_value = false;
    if ((pp->last_read_ok) && (pp->is_numeric))
    {
        pp->start_value = pp->last_raw;
        pp->have_start_value = true;
    }
}

/*********************************************************************//**
**
** ResetPsParamCollection
**
** Starts collection for a parameter afresh, as it (or its sample set) has just been enabled
**
** \param   pp - pointer to parameter
**
** \return  None
**
**************************************************************************/
void ResetPsParamCollection(ps_param_t *pp)
{
    pp->last_read_ok = false;
    pp->failures = 0;
    pp->threshold_state = kThresholdState_Unknown;
    ResetPsParamInterval(pp);
}

/*********************************************************************//**
**
** ClearPsParamStats
**
** Frees the statistics stored for a parameter, and replaces them with the specified number of empty statistics
**
** \param   pp - pointer to parameter
** \param   old_num_stats - number of statistics currently allocated
** \param   new_num_stats - number of empty statistics to allocate
**
** \return  None
**
**************************************************************************/
void ClearPsParamStats(ps_param_t *pp, int old_num_stats, int new_num_stats)
{
    int i;
    int size;

    // Free all stored statistics
    if (pp->stats != NULL)
    {
        for (i=0; i < old_num_stats; i++)
        {
            USP_SAFE_FREE(pp->stats[i].value);
        }
        USP_FREE(pp->stats);
        pp->stats = NULL;
    }

    // Exit if no statistics need allocating
    if (new_num_stats == 0)
    {
        return;
    }

    // Allocate empty statistics
    size = new_num_stats*sizeof(ps_stat_t);
    pp->stats = USP_MALLOC(size);
    memset(pp->stats, 0, size);
}

/*********************************************************************//**
**
** DropOldestSamples
**
** Removes the specified number of the oldest samples stored by a sample set (and the matching statistics of its parameters)
**
** \param   ss - pointer to sample set
** \param   num_to_drop - number of samples to remove
**
** \return  None
**
**************************************************************************/
void DropOldestSamples(ps_sample_set_t *ss, int num_to_drop)
{
    int i;
    int j;
    int num_to_keep;
    ps_param_t *pp;

    USP_ASSERT(num_to_drop <= ss->num_samples);
    num_to_keep = ss->num_samples - num_to_drop;

    // Remove the oldest statistics of each parameter
    for (i=0; i < ss->num_params; i++)
    {
        pp = &ss->params[i];
        for (j=0; j < num_to_drop; j++)
        {
            USP_SAFE_FREE(pp->stats[j].value);
        }
        memmove(&pp->stats[0], &pp->stats[num_to_drop], num_to_keep*sizeof(ps_stat_t));
    }

    // Remove the oldest samples
    memmove(&ss->samples[0], &ss->samples[num_to_drop], num_to_keep*sizeof(ps_sample_t));
    ss->num_samples = num_to_keep;
}

/*********************************************************************//**
**
** DiscardSamples
**
** Discards all samples stored by a sample set (and the statistics of its parameters)
**
** \param   ss - pointer to sample set
**
** \return  None
**
**************************************************************************/
void DiscardSamples(ps_sample_set_t *ss)
{
    int i;

    for (i=0; i < ss->num_params; i++)
    {
        ClearPsParamStats(&ss->params[i], ss->num_samples, 0);
    }

    USP_SAFE_FREE(ss->samples);
    ss->num_samples = 0;
    ss->is_forced = false;
}

/*********************************************************************//**
**
** SendPushEvent
**
** Sends the Device.PeriodicStatistics.SampleSet.{i}.Push! event containing the stored statistics of all enabled parameters
** to the controller that created the sample set
**
** \param   ss - pointer to sample set
**
** \return  USP_ERR_OK if the event was processed, otherwise an error
**
**************************************************************************/
int SendPushEvent(ps_sample_set_t *ss)
{
    int i;
    int err;
    int arg_instance;
    ps_param_t *pp;
    kv_vector_t event_args;
    char path[MAX_DM_PATH];
    char key[MAX_DM_PATH];
    char *buf;
    combined_role_t *role;
    combined_role_t combined_role;
    int cont_instance;

    // Exit if USP notifications cannot be sent yet (the Boot! event has not been sent)
    if (DM_EXEC_IsNotificationsEnabled() == false)
    {
        return USP_ERR_OK;
    }

    // Exit if unable to determine which controller to send the event to
    err = CalcSampleSetCombinedRole(ss, &role, &combined_role, &cont_instance);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Form the event arguments, one set for each enabled parameter
    buf = USP_MALLOC(MAX_DM_VALUE_LEN);
    USP_ARG_Init(&event_args);
    arg_instance = 1;
    for (i=0; i < ss->num_params; i++)
    {
        // Skip parameters that are not enabled
        pp = &ss->params[i];
        if (pp->is_enabled == false)
        {
            continue;
        }

        USP_SNPRINTF(key, sizeof(key), "Parameter.%d.Reference", arg_instance);
        USP_ARG_Add(&event_args, key, pp->reference);

        USP_SNPRINTF(key, sizeof(key), "Parameter.%d.Values", arg_instance);
        err = FormPsParamValues(ss, pp, buf, MAX_DM_VALUE_LEN);
        if (err != USP_ERR_OK)
        {
            USP_LOG_Error("%s: Sample set %d parameter %d report exceeds MAX_DM_VALUE_LEN", __FUNCTION__, ss->instance, pp->instance);
            goto exit;
        }
        USP_ARG_Add(&event_args, key, buf);

        USP_SNPRINTF(key, sizeof(key), "Parameter.%d.SampleSeconds", arg_instance);
        FormPsParamSampleSeconds(ss, pp, buf, MAX_DM_VALUE_LEN);
        USP_ARG_Add(&event_args, key, buf);

        USP_SNPRINTF(key, sizeof(key), "Parameter.%d.SuspectData", arg_instance);
        FormPsParamSuspectData(ss, pp, buf, MAX_DM_VALUE_LEN);
        USP_ARG_Add(&event_args, key, buf);

        USP_SNPRINTF(key, sizeof(key), "Parameter.%d.Failures", arg_instance);
        USP_ARG_AddUnsigned(&event_args, key, pp->failures);

        arg_instance++;
    }

    USP_SNPRINTF(path, sizeof(path), "%s.%d.Push!", SAMPLE_SET_ROOT, ss->instance);
    DEVICE_SUBSCRIPTION_ProcessAllEventCompleteSubscriptions(path, &event_args, cont_instance);
    err = USP_ERR_OK;

exit:
    USP_ARG_Destroy(&event_args);
    USP_FREE(buf);
    return err;
}

/*********************************************************************//**
**
** CalcSampleSetCombinedRole
**
** Determines the role to use when reading the parameters of a sample set, and the controller to send Push! events to
** These are based on the controller that created the sample set
**
** \param   ss - pointer to sample set
** \param   role - pointer to variable in which to return a pointer to the role to use
** \param   combined_role - pointer to structure in which to return the calculated role (if role points to it)
** \param   cont_instance - pointer to variable in which to return the instance of the controller which created the sample set
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int CalcSampleSetCombinedRole(ps_sample_set_t *ss, combined_role_t **role, combined_role_t *combined_role, int *cont_instance)
{
    int err;
    char path[MAX_DM_PATH];
    char controller_path[MAX_DM_PATH];

    // Exit if unable to get Controller (value = reference to row in controller table)
    USP_SNPRINTF(path, sizeof(path), "%s.%d.Controller", SAMPLE_SET_ROOT, ss->instance);
    err = DATA_MODEL_GetParameterValue(path, controller_path, sizeof(controller_path), 0);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // A factory reset sample set must also identify its owner; never collect with unrestricted permissions
    if (controller_path[0] == '\0')
    {
        USP_ERR_SetMessage("%s: %s.%d has no owning controller", __FUNCTION__, SAMPLE_SET_ROOT, ss->instance);
        return USP_ERR_INVALID_VALUE;
    }

    // Exit if unable to extract the instance number of the controller that created this sample set
    // NOTE: If the controller is deleted, then this sample set should have been deleted
    err = DM_ACCESS_ValidateReference(controller_path, "Device.LocalAgent.Controller.{i}", cont_instance);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    // Exit if unable to calculate the role associated with this controller
    err = DEVICE_CONTROLLER_GetCombinedRoleByInstance(*cont_instance, combined_role);
    if (err != USP_ERR_OK)
    {
        return err;
    }

    *role = combined_role;
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** NeedsInternalSampling
**
** Determines whether any enabled parameter in the sample set requires the parameters to be read
** more frequently than once per sample interval
**
** \param   ss - pointer to sample set
**
** \return  true if the parameters need to be read at the internal sample interval
**
**************************************************************************/
bool NeedsInternalSampling(ps_sample_set_t *ss)
{
    int i;
    ps_param_t *pp;

    for (i=0; i < ss->num_params; i++)
    {
        pp = &ss->params[i];
        if ((pp->is_enabled) && (pp->calc_mode != kCalcMode_Latest))
        {
            return true;
        }
    }

    return false;
}

/*********************************************************************//**
**
** ScheduleNextTick
**
** Reloads the sample set's sync timer with the time at which the parameters should next be read
**
** \param   ss - pointer to sample set
**
** \return  USP_ERR_OK if successful
**
**************************************************************************/
int ScheduleNextTick(ps_sample_set_t *ss)
{
    time_t next_time;
    time_t internal_time;

    // Exit if the sample set is not collecting (as it will not have a registered sync timer to reload)
    if (ss->is_enabled == false)
    {
        return USP_ERR_OK;
    }

    // By default, the parameters are next read at the end of the sample interval
    next_time = ss->interval_end_time;

    // However they may need to be read earlier, if any parameter is calculated from multiple samples within the sample interval
    if (NeedsInternalSampling(ss))
    {
        internal_time = ss->last_tick_time + PERIODIC_STATS_INTERNAL_SAMPLE_INTERVAL;
        next_time = MIN(next_time, internal_time);
    }

    return SYNC_TIMER_Reload(ProcessSampleSet, ss->instance, next_time);
}

/*********************************************************************//**
**
** IsFetchBoundary
**
** Determines whether an interval end is aligned with the configured fetch interval
** This avoids multiplying SampleInterval by FetchSamples, which can overflow time_t.
**
** \param   ss - pointer to sample set
** \param   end_time - end of the completed sample interval
**
** \return  true if a Push! event is due
**
**************************************************************************/
bool IsFetchBoundary(ps_sample_set_t *ss, time_t end_time)
{
    time_t elapsed;
    time_t interval_number;

    elapsed = end_time - ss->effective_time_reference;
    USP_ASSERT((elapsed % ss->sample_interval) == 0);
    interval_number = elapsed / ss->sample_interval;
    if ((interval_number % ss->fetch_samples) == 0)
    {
        return true;
    }

    return false;
}

/*********************************************************************//**
**
** CalcWaitTimeToNextInterval
**
** Determines the number of seconds until the next sample interval completes
**
** \param   interval - Device.PeriodicStatistics.SampleSet.{i}.SampleInterval
** \param   time_reference - Device.PeriodicStatistics.SampleSet.{i}.TimeReference (or the effective time reference, if unknown)
**
** \return  Number of seconds until the next sample interval completes, in the range [1:interval]
**
**************************************************************************/
unsigned CalcWaitTimeToNextInterval(time_t interval, time_t time_reference)
{
    time_t cur_time;
    time_t wait_time;

    cur_time = time(NULL);
    wait_time = interval - ((cur_time - time_reference) % interval);
    if (wait_time > interval)          // Needed if time_reference > cur_time
    {
        wait_time -= interval;         // Do not use % operator, as we never want to get a value of 0 (want 'interval' instead)
    }

    return wait_time;
}

/*********************************************************************//**
**
** FormatNumber
**
** Formats a statistic value as a string, using 17 significant digits to preserve double precision
** (integers are formatted without a decimal point)
**
** \param   value - value to format
** \param   buf - pointer to buffer in which to return the string
** \param   len - length of buffer
**
** \return  None
**
**************************************************************************/
void FormatNumber(double value, char *buf, int len)
{
    USP_SNPRINTF(buf, len, "%.17g", value);
}

/*********************************************************************//**
**
** AppendToList
**
** Appends an item to a comma separated list being formed in a buffer
**
** \param   buf - pointer to buffer containing the list
** \param   len - length of buffer
** \param   pos - pointer to variable containing the current length of the list in the buffer (updated by this function)
** \param   item - item to append
** \param   index - index of this entry in the list, including empty entries
**
** \return  USP_ERR_OK if the complete item fits, otherwise USP_ERR_RESOURCES_EXCEEDED
**
**************************************************************************/
int AppendToList(char *buf, int len, int *pos, char *item, int index)
{
    int written;
    char *separator;

    // Never return a silently truncated value or a partial list entry
    separator = (index == 0) ? "" : ",";
    if (*pos + strlen(separator) + strlen(item) >= len)
    {
        USP_ERR_SetMessage("%s: Statistics list exceeds the available buffer (%d bytes)", __FUNCTION__, len);
        return USP_ERR_RESOURCES_EXCEEDED;
    }

    written = snprintf(&buf[*pos], len - *pos, "%s%s", separator, item);
    *pos += written;
    return USP_ERR_OK;
}

/*********************************************************************//**
**
** FormPsParamValues
**
** Forms the comma separated list for Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.Values
**
** \param   ss - pointer to sample set containing the parameter
** \param   pp - pointer to parameter
** \param   buf - pointer to buffer in which to return the list
** \param   len - length of buffer
**
** \return  USP_ERR_OK if the complete list fits, otherwise USP_ERR_RESOURCES_EXCEEDED
**
**************************************************************************/
int FormPsParamValues(ps_sample_set_t *ss, ps_param_t *pp, char *buf, int len)
{
    int i;
    int pos;
    int err;
    int encoded_len;
    ps_stat_t *stat;
    char *value;
    char *encoded;

    pos = 0;
    buf[0] = '\0';
    for (i=0; i < ss->num_samples; i++)
    {
        // Samples for which no data was collected are represented by an empty entry in the list
        stat = &pp->stats[i];
        value = (stat->value != NULL) ? stat->value : "";
        // TR-106 list entries use percent encoding, including literal percent characters
        encoded_len = 3*strlen(value) + 1;
        encoded = USP_MALLOC(encoded_len);
        TEXT_UTILS_PercentEncodeString(value, encoded, encoded_len, "-._~", 0);
        err = AppendToList(buf, len, &pos, encoded, i);
        USP_FREE(encoded);
        if (err != USP_ERR_OK)
        {
            buf[0] = '\0';
            return err;
        }
    }

    return USP_ERR_OK;
}

/*********************************************************************//**
**
** FormPsParamSampleSeconds
**
** Forms the comma separated list for Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.SampleSeconds
**
** \param   ss - pointer to sample set containing the parameter
** \param   pp - pointer to parameter
** \param   buf - pointer to buffer in which to return the list
** \param   len - length of buffer
**
** \return  None
**
**************************************************************************/
void FormPsParamSampleSeconds(ps_sample_set_t *ss, ps_param_t *pp, char *buf, int len)
{
    int i;
    int pos;
    char item[16];

    pos = 0;
    buf[0] = '\0';
    for (i=0; i < ss->num_samples; i++)
    {
        USP_SNPRINTF(item, sizeof(item), "%u", pp->stats[i].sample_seconds);
        AppendToList(buf, len, &pos, item, i);
    }
}

/*********************************************************************//**
**
** FormPsParamSuspectData
**
** Forms the comma separated list for Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}.SuspectData
**
** \param   ss - pointer to sample set containing the parameter
** \param   pp - pointer to parameter
** \param   buf - pointer to buffer in which to return the list
** \param   len - length of buffer
**
** \return  None
**
**************************************************************************/
void FormPsParamSuspectData(ps_sample_set_t *ss, ps_param_t *pp, char *buf, int len)
{
    int i;
    int pos;
    char *item;

    pos = 0;
    buf[0] = '\0';
    for (i=0; i < ss->num_samples; i++)
    {
        item = (pp->stats[i].is_suspect) ? "1" : "0";
        AppendToList(buf, len, &pos, item, i);
    }
}

/*********************************************************************//**
**
** FormSampleSetSampleSeconds
**
** Forms the comma separated list for Device.PeriodicStatistics.SampleSet.{i}.SampleSeconds
**
** \param   ss - pointer to sample set
** \param   buf - pointer to buffer in which to return the list
** \param   len - length of buffer
**
** \return  None
**
**************************************************************************/
void FormSampleSetSampleSeconds(ps_sample_set_t *ss, char *buf, int len)
{
    int i;
    int pos;
    ps_sample_t *sample;
    char item[16];

    pos = 0;
    buf[0] = '\0';
    for (i=0; i < ss->num_samples; i++)
    {
        sample = &ss->samples[i];
        USP_SNPRINTF(item, sizeof(item), "%u", (unsigned)(sample->end_time - sample->start_time));
        AppendToList(buf, len, &pos, item, i);
    }
}

/*********************************************************************//**
**
** FindFreeSampleSet
**
** Finds a free slot in the sample_sets[] array
**
** \param   None
**
** \return  pointer to a free sample set slot, or NULL if unable to find a free slot
**
**************************************************************************/
ps_sample_set_t *FindFreeSampleSet(void)
{
    int i;
    ps_sample_set_t *ss;

    // Iterate over all sample sets, exiting if a free one has been found
    for (i=0; i<PERIODIC_STATS_MAX_SAMPLE_SETS; i++)
    {
        ss = &sample_sets[i];
        if (ss->instance == INVALID)
        {
            return ss;
        }
    }

    // If the code gets here, no free slot was found
    return NULL;
}

/*********************************************************************//**
**
** FindSampleSet
**
** Finds the specified sample set
**
** \param   instance - instance number of the sample set in Device.PeriodicStatistics.SampleSet.{i}
**
** \return  pointer to sample set, or NULL if no sample set with the specified instance number exists
**
**************************************************************************/
ps_sample_set_t *FindSampleSet(int instance)
{
    int i;
    ps_sample_set_t *ss;

    // Iterate over all sample sets, exiting if a matching one has been found
    for (i=0; i<PERIODIC_STATS_MAX_SAMPLE_SETS; i++)
    {
        ss = &sample_sets[i];
        if (ss->instance == instance)
        {
            return ss;
        }
    }

    // If the code gets here, no matching sample set was found
    return NULL;
}

/*********************************************************************//**
**
** FindPsParam
**
** Finds the specified parameter within a sample set
**
** \param   ss - pointer to sample set
** \param   instance - instance number of the parameter in Device.PeriodicStatistics.SampleSet.{i}.Parameter.{i}
**
** \return  pointer to parameter, or NULL if no parameter with the specified instance number exists in the sample set
**
**************************************************************************/
ps_param_t *FindPsParam(ps_sample_set_t *ss, int instance)
{
    int i;
    ps_param_t *pp;

    // Iterate over all parameters in the sample set, exiting if a matching one has been found
    for (i=0; i < ss->num_params; i++)
    {
        pp = &ss->params[i];
        if (pp->instance == instance)
        {
            return pp;
        }
    }

    // If the code gets here, no matching parameter was found
    return NULL;
}

#endif // REMOVE_DEVICE_PERIODIC_STATS
