<?php
/*
 * Kirk addition (first shipped in 2.39.0-36): per-group headcount listing
 * for a selected period, with CSV / TSV export.
 * Pure addition — no upstream file is modified. Named after the Headcount
 * feature (congregation_headcount / person_group_headcount records).
 */
class View_Attendance__Headcounts extends View
{
	var $_start_date;
	var $_end_date;
	var $_rows = NULL;

	static function getMenuPermissionLevel()
	{
		return PERM_VIEWATTENDANCE;
	}

	function getTitle()
	{
		return _('Headcounts');
	}

	function processView()
	{
		$this->_start_date = process_widget('start_date', Array('type' => 'date'));
		$this->_end_date = process_widget('end_date', Array('type' => 'date'));
		if (is_null($this->_end_date)) {
			$this->_end_date = date('Y-m-d');
		}
		if (is_null($this->_start_date)) {
			$this->_start_date = date('Y-m-d', strtotime($this->_end_date.' -3 months'));
		}

		$db = &$GLOBALS['db'];
		$sql = 'SELECT x.entitytype, x.entity, x.date, x.number
				FROM (
					SELECT "congregation" AS entitytype, c.name AS entity, hc.date, hc.number
					FROM congregation_headcount hc
					JOIN congregation c ON c.id = hc.congregationid
					UNION ALL
					SELECT "person_group" AS entitytype, g.name AS entity, hc.date, hc.number
					FROM person_group_headcount hc
					JOIN person_group g ON g.id = hc.person_groupid
				) x
				WHERE x.date BETWEEN '.$db->quote($this->_start_date).' AND '.$db->quote($this->_end_date).'
				ORDER BY x.entitytype, x.entity, x.date';
		$res = $db->queryAll($sql);
		if (is_a($res, 'MDB2_Error')) {
			trigger_error($res->getMessage(), E_USER_ERROR);
		}
		$this->_rows = $res;

		if (array_get($_REQUEST, 'export_format')) {
			$this->_export(array_get($_REQUEST, 'export_format'));
		}
	}

	function _export($format)
	{
		if (!in_array($format, Array('csv', 'tsv'))) $format = 'csv';
		$delim = ($format == 'csv') ? ',' : "\t";
		header('Content-type: text/'.$format.'; charset=UTF-8');
		header('Content-Disposition: attachment; filename="headcounts.'.$format.'"');
		$out = fopen('php://output', 'w');
		fwrite($out, implode($delim, Array('Type', 'Name', 'Date', 'Headcount'))."\r\n");
		foreach ($this->_rows as $row) {
			fwrite($out, implode($delim, Array(
				($row['entitytype'] == 'congregation') ? 'Congregation' : 'Group',
				$row['entity'],
				$row['date'],
				$row['number'],
			))."\r\n");
		}
		fclose($out);
		exit;
	}

	function printView()
	{
		?>
		<form method="get" style="line-height: 200%" class="well well-small form-inline">
		<input type="hidden" name="view" value="<?php echo ents($_REQUEST['view']); ?>" />
		<?php echo _('Show the recorded headcounts for each congregation and group'); ?> <br />
		<?php echo _('between'); ?> <?php print_widget('start_date', Array('type' => 'date'), $this->_start_date); ?>
		<?php echo _('and'); ?> <?php print_widget('end_date', Array('type' => 'date'), $this->_end_date); ?>
		<input type="submit" class="btn" value="<?php echo _('Go'); ?>" />
		</form>
		<?php

		if (empty($this->_rows)) {
			?>
			<p class="alert alert-info"><?php echo _('No headcounts have been recorded in the selected period.'); ?></p>
			<?php
			return;
		}

		// group rows by type and entity
		$sections = Array(
			'congregation' => Array('title' => _('Congregations'), 'rows' => Array()),
			'person_group' => Array('title' => _('Groups'), 'rows' => Array()),
		);
		foreach ($this->_rows as $row) {
			$sections[$row['entitytype']]['rows'][$row['entity']][] = $row;
		}

		$q = Array(
			'view' => $_REQUEST['view'],
			'start_date' => $this->_start_date,
			'end_date' => $this->_end_date,
		);
		$qcsv = http_build_query($q + Array('export_format' => 'csv'));
		$qtsv = http_build_query($q + Array('export_format' => 'tsv'));

		foreach ($sections as $type => $section) {
			if (empty($section['rows'])) continue;
			?>
			<h3><?php echo ents($section['title']); ?></h3>
			<?php
			foreach ($section['rows'] as $entity => $rows) {
				$sum = 0;
				foreach ($rows as $row) $sum += $row['number'];
				$avg = $sum / count($rows);
				?>
				<div class="span4 attendance-headcounts-group">
					<table class="table table-bordered attendance-stats">
						<thead>
							<tr>
								<th colspan="2"><?php echo ents($entity); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ($rows as $row) { ?>
								<tr>
									<td><?php echo date('j M Y', strtotime($row['date'])); ?></td>
									<td style="text-align: right"><?php echo (int)$row['number']; ?></td>
								</tr>
							<?php } ?>
						</tbody>
						<tfoot>
							<tr class="headcount">
								<th><?php echo _('Average'); ?> (<?php echo count($rows); ?> <?php echo _('dates'); ?>)</th>
								<td style="text-align: right"><?php echo number_format($avg, 1); ?></td>
							</tr>
						</tfoot>
					</table>
				</div>
				<?php
			}
		}
		?>
		<div style="clear: both">
			<p>
				<a href="?<?php echo ents($qcsv); ?>" class="btn"><?php echo _('Download CSV'); ?></a>
				<a href="?<?php echo ents($qtsv); ?>" class="btn"><?php echo _('Download TSV'); ?></a>
			</p>
		</div>
		<?php
	}
}
