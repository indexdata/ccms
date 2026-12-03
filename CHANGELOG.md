# development

* The action `retire` has been renamed to `select`.

* The project property `filter` has been renamed to `object_filter`.

# v0.0.35

* Harvesting now automatically resumes where it left off when the
  server is restarted.

* The data source for harvesting can now be set in the server
  configuration file.

# v0.0.34

* A new project property `filter` has been added.  It names an
  existing filter that will be automatically applied to all queries on
  the set `object` within the project.

* A new attribute `library_count` has been added which contains the
  number of libraries holding the object.

* The command `select` now supports specifying a list of attributes to
  display.

* A new attribute `source_record` has been added which contains the
  source XML record.  This attribute is not included in the output of
  a "select *" command but must be requested with "select
  source_record" etc.

# v0.0.33

* Fixed Boolean value bug in search conditions.

# v0.0.32

* Added attribute `track`.

* Added commands `show tracks` and `show track`.

* Added commands `create track`, `alter track`, and `drop track`.

* Search conditions now support `not like` and `not ilike`.

* Improved handling of Boolean values in search conditions.

# v0.0.31

* Added attributes `library_holdings_count`,
  `online_database_holdings_count`, and `vendor_holdings_count`.

* Search conditions now support `is null`, `is not null`, and `not in`
  for applicable attributes.

# v0.0.30

* The command `update` now supports:
  - setting multiple attributes at once
  - a general search condition in the `where` clause
  - updating all objects by omitting the `where` clause

* Search conditions now support the `in` operator to test equality
  with multiple values.

* Added property `title` to sets.

* Added command `alter set`.

* Server configuration now supports logging connections, statements,
  and duration.

* The command `select version()` has been replaced with the command
  `show version`.

# v0.0.29

* Commands `show filters` and `show sets` now return project name in a
  separate column.

* Filters now have a project name space.

* Added command `show filters in project`.

* Added command `drop filter`.

* Added `cascade` option to the command `drop project`.

* Added the attribute `holdings_count`.

# v0.0.28

* Added commands `show fund`, `alter fund`, and `drop fund`.

* Removed command `archive project`.

* The `show projects` command now returns the project title.

* Added `create filter` and `show filters` commands and `filter()`
  operator.

* Added experimental input validator `ccms.Validator`.

# v0.0.27

* Added `Error()` and `ErrorIndex()` functions to `ccms.Response`.

* Added the attribute `decision`.

* Added the `select version()` command.

# v0.0.26

* The `reserve` set has been superseded by the `object` set in each
  project.

* Added the `update` command for changing `object` attributes.

* Added the `create fund` and `show funds` commands.

* Added the `show sets in project` command.

* The project property `locations` has been removed.

* Added the `archive project` command, to be used instead of `drop
  project`.

* The `drop project` command now only drops archived projects.

* Added the `show projects archived` command.

# v0.0.25

* In `alter project`:

  - Name values used as identifiers are no longer enclosed in
    quotation marks.

  - Values of the `action` property are now restricted to preset names
    (listed in the documentation).

  - The property `locations` has been superseded by new properties
    `origins` and `destinations`, and will be removed in the future.

  - Added the action `drop all`.

  - An error is no longer returned when adding a subvalue to a
    composite property that already contains the subvalue.

* Added the `drop project` command.

* In `select`, added support for `like` and `ilike` pattern matching
  operators.

# v0.0.24

* Added `alter project` command.

# v0.0.23

* Added `create project` command.

# v0.0.22

* Added support for count function.

# v0.0.21

* Added prop.Prop for structured properties.

# v0.0.20

* Added support for projects.

* Added `show projects` and `show project` commands.

* Added `create user` command.

* Added `show users` command.

* Added user authentication.

* The `limit` clause is no longer required with `select`.  Result sets
  larger than 10000 records per `select` return an error.

# v0.0.19

* Upgraded to Go 1.26.

# v0.0.18

* Added `delete` command.

* Added `drop set` command.

* Abstracted client interface to minimize breaking changes.

# v0.0.17

* Breaking change:  Commands may be combined into a single request,
  separated by semicolons.  For this reason, `ccms.Response` now
  contains a slice of results that correspond to each command.

* Added support for `offset` in the `select` command.

# v0.0.16

* Breaking change:  Data rows may contain both `string` and `int64`
  types.  The `Values` field in `ccms.DataRow` now has type `[]any`.

* Attribute data types are provided by the `Type` field in
  `ccms.FieldDescription`.  `Type` can be `"text"` (`string`) or
  `"bigint"` (`int64`).

* Added support for Boolean expressions in the `where` clause of
  `select` and `insert` commands.

* Added support for `order by` in the `select` command.

