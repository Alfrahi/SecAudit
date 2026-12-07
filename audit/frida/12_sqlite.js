/* SQLite and Room read-back / raw query instrumentation.
 * Reports query shape, table hints, bind counts, and row counts only — never row data.
 */
__register(function () {
  var _INTERNAL_META_TABLES = {
    sqlite_master: true,
    sqlite_temp_master: true,
    sqlite_sequence: true,
    android_metadata: true,
    room_master_table: true,
    workspec: true,
    worktag: true,
    workname: true,
    workprogress: true,
    system_id_info: true,
    dependency: true,
    preference: true,
  };

  function _sqlShape(sql, bindCount) {
    var s = sql === null || sql === undefined ? '' : String(sql);
    var verbMatch = s.trim().match(/^([A-Za-z]+)/);
    var sqlOp = verbMatch ? verbMatch[1].toUpperCase() : 'UNKNOWN';
    var tblMatch = s.match(/(?:FROM|INTO|UPDATE|TABLE(?:\s+IF\s+(?:NOT\s+)?EXISTS)?)\s+[`"\[]?([A-Za-z0-9_.$]+)/i);
    var table = tblMatch ? __clip(tblMatch[1], 60) : '';
    var hasPlaceholder = s.indexOf('?') !== -1;
    var isDdlOrMeta = sqlOp === 'CREATE' || sqlOp === 'DROP' || sqlOp === 'ALTER' || sqlOp === 'PRAGMA' ||
      !!_INTERNAL_META_TABLES[table.toLowerCase()];
    var hasInline =
      !isDdlOrMeta &&
      bindCount === 0 &&
      !hasPlaceholder &&
      /\b(?:WHERE|AND|OR|LIKE|SET|VALUES)\b[\s\S]*?(?:'[^']{2,}'|"[^"]{2,}"|=\s*-\d+|=\s*(?:[2-9]|\d{2,})\b|VALUES\s*\([^)]*-\d+|VALUES\s*\([^)]*(?:[2-9]|\d{2,})\b)/i.test(s);
    return {
      sql_op: sqlOp,
      table: table,
      sensitive_hint: SENSITIVE.test(s),
      inline_literal: hasInline,
    };
  }

  function _hasSensitiveCols(cols) {
    if (!cols) return false;
    try {
      for (var i = 0; i < cols.length; i++) {
        if (SENSITIVE.test(String(cols[i]))) return true;
      }
    } catch (e) {}
    return false;
  }

  function _countCursorRows(cursor) {
    return __safe(function () {
      return cursor && cursor.getCount ? cursor.getCount() : null;
    });
  }

  function _hookQueryMethod(cls, clsName, methodName, isRawSql, isExec) {
    if (!cls[methodName] || !cls[methodName].overloads) return;
    var ovs = cls[methodName].overloads;
    for (var i = 0; i < ovs.length; i++) {
      (function (ov) {
        ov.implementation = function () {
          var self = this;
          var args = Array.prototype.slice.call(arguments);
          var payload = {
            event: clsName.indexOf('androidx.') === 0 ? 'room_query' : 'sqlite_query',
            cls: clsName,
            method: methodName,
            op: methodName,
            has_raw_sql: !!isRawSql,
            args_count: 0,
            inline_literal: false,
            sensitive_hint: false,
            table: '',
            sql_op: isExec ? 'EXEC' : 'SELECT',
          };
          try {
            if (isRawSql) {
              var sqlArg = '';
              var bindLen = 0;
              for (var k = 0; k < args.length; k++) {
                if (typeof args[k] === 'string' && !sqlArg) {
                  sqlArg = args[k];
                } else if (args[k] && typeof args[k].length === 'number' && typeof args[k] !== 'string') {
                  bindLen = args[k].length;
                }
              }
              var shape = _sqlShape(sqlArg, bindLen);
              payload.sql_op = shape.sql_op;
              payload.table = shape.table;
              payload.sensitive_hint = shape.sensitive_hint;
              payload.inline_literal = shape.inline_literal;
              payload.args_count = bindLen;
            } else {
              var tbl = '';
              var sensCols = false;
              var selArgsLen = 0;
              for (var j = 0; j < args.length; j++) {
                if (!tbl && typeof args[j] === 'string') {
                  tbl = __clip(args[j], 60);
                } else if (args[j] && typeof args[j].length === 'number' && typeof args[j] !== 'string') {
                  if (_hasSensitiveCols(args[j])) sensCols = true;
                  if (j > 2) selArgsLen = args[j].length;
                }
              }
              payload.table = tbl;
              payload.args_count = selArgsLen;
              payload.sensitive_hint = SENSITIVE.test(tbl) || sensCols;
            }
          } catch (e) {}
          var rv = ov.apply(self, arguments);
          if (!isExec) {
            var rows = _countCursorRows(rv);
            if (rows !== null && rows !== undefined) payload.row_count = rows;
          }
          __send('sqlite', payload);
          return rv;
        };
      })(ovs[i]);
    }
  }

  __install('android.database.sqlite.SQLiteDatabase', 240, function (DB) {
    _hookQueryMethod(DB, 'android.database.sqlite.SQLiteDatabase', 'query', false, false);
    _hookQueryMethod(DB, 'android.database.sqlite.SQLiteDatabase', 'queryWithFactory', false, false);
    _hookQueryMethod(DB, 'android.database.sqlite.SQLiteDatabase', 'rawQuery', true, false);
    _hookQueryMethod(DB, 'android.database.sqlite.SQLiteDatabase', 'rawQueryWithFactory', true, false);
    _hookQueryMethod(DB, 'android.database.sqlite.SQLiteDatabase', 'execSQL', true, true);
  });

  __install('androidx.sqlite.db.SupportSQLiteDatabase', 3, function (SupportDB) {
    _hookQueryMethod(SupportDB, 'androidx.sqlite.db.SupportSQLiteDatabase', 'query', true, false);
    _hookQueryMethod(SupportDB, 'androidx.sqlite.db.SupportSQLiteDatabase', 'execSQL', true, true);
  }, true);

  __install('androidx.room.RoomDatabase', 3, function (RoomDB) {
    _hookQueryMethod(RoomDB, 'androidx.room.RoomDatabase', 'query', false, false);
  }, true);
});
