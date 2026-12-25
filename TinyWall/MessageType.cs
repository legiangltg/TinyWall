namespace pylorak.TinyWall
{
    // Possible message types from controller to service
    public enum MessageType
    {
        // General responses
        INVALID_COMMAND,
        RESPONSE_ERROR,
        RESPONSE_LOCKED,
        COM_ERROR,

        // Read commands (>31)
        GET_SETTINGS = 32,
        GET_PROCESS_PATH,
        GET_PROCESS_DETAILS,
        READ_FW_LOG,
        READ_CONNECTION_HISTORY,
        READ_CONNECTION_HISTORY_DAYS,
        GET_CUSTOM_HOSTS,
        IS_LOCKED,
        GET_PROCESS_TRAFFIC,

        // Unprivileged write commands (>1023)
        UNLOCK = 1024,
        ADD_CONNECTION_HISTORY,

        // Privileged write commands (>2047)
        MODE_SWITCH = 2048,
        REINIT,
        PUT_SETTINGS,
        LOCK,
        SET_PASSPHRASE,
        STOP_SERVICE,
        MINUTE_TIMER,
        REENUMERATE_ADDRESSES,
        DELETE_CONNECTION_HISTORY,
        CLEAR_CONNECTION_HISTORY,
        SET_CUSTOM_HOSTS,

        // Service-to-client messages
        DATABASE_UPDATED,

        // Service-to-service only (>4095)
        ADD_TEMPORARY_EXCEPTION = 4096,
        RELOAD_WFP_FILTERS,
        DISPLAY_POWER_EVENT,
        QUEUE_WILDCARD_SCAN,
    }
}
